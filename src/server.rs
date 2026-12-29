use crate::brutal::BrutalFactory;
use crate::config::ServerConfig;
use crate::fec::{FecDecoder, FecEncoder, FEC_MAX_OVERHEAD};
use crate::protocol::{
    fragment_udp, read_client_hello, read_tcp_request, write_server_hello, Defragger, UdpPacket,
    STREAM_CTRL, STREAM_TCP,
};
use crate::wzry_udp::{create_udp_socket, BatchedWzrySocket};
use anyhow::{anyhow, Context, Result};
use quinn::{Connection, Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, Notify};

fn load_tls_certs_and_key(
    cert_path: &str,
    key_path: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let mut cert_reader = BufReader::new(File::open(cert_path).context("open cert")?);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut key_reader = BufReader::new(File::open(key_path).context("open key")?);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow!("no private key found in {}", key_path))?;
    Ok((certs, key))
}

fn build_transport_config(cfg: &ServerConfig, brutal: Arc<BrutalFactory>) -> Result<TransportConfig> {
    let mut tc = TransportConfig::default();
    tc.stream_receive_window(cfg.recv_window_conn.into());
    tc.receive_window(cfg.recv_window.into());
    tc.send_window(u64::from(cfg.recv_window));
    tc.max_concurrent_bidi_streams(1024u32.into());
    tc.max_concurrent_uni_streams(64u32.into());
    tc.keep_alive_interval(Some(Duration::from_secs(10)));
    tc.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
    tc.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    tc.datagram_send_buffer_size(4 * 1024 * 1024);
    tc.congestion_controller_factory(brutal);
    if cfg.initial_mtu >= 1200 {
        tc.initial_mtu(cfg.initial_mtu);
    }
    if cfg.ack_threshold > 0 {
        let mut ack_cfg = quinn::AckFrequencyConfig::default();
        ack_cfg.ack_eliciting_threshold(quinn::VarInt::from_u32(cfg.ack_threshold.min(64) as u32));
        ack_cfg.max_ack_delay(Some(Duration::from_millis(10)));
        tc.ack_frequency_config(Some(ack_cfg));
    }
    if cfg.disable_mtu_discovery {
        tc.mtu_discovery_config(None);
    }
    Ok(tc)
}

fn normalize_listen_addr(s: &str) -> Result<SocketAddr> {
    let s = if s.starts_with(':') {
        format!("[::]{}", s)
    } else {
        s.to_string()
    };
    Ok(s.parse()?)
}

pub async fn run_server(cfg: ServerConfig) -> Result<()> {
    let (certs, key) = load_tls_certs_and_key(&cfg.cert, &cfg.key)?;
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![cfg.alpn.as_bytes().to_vec()];

    let initial_bps = if cfg.up_mbps > 0 {
        cfg.up_mbps * 1_000_000 / 8
    } else {
        500 * 1_000_000 / 8
    };
    let brutal = Arc::new(BrutalFactory::new(initial_bps, cfg.cwnd_mult));
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut qcfg = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));
    qcfg.transport_config(Arc::new(build_transport_config(&cfg, brutal.clone())?));

    let listen_addr = normalize_listen_addr(&cfg.listen)?;
    let raw_sock = create_udp_socket(listen_addr, cfg.socket_buffer)?;
    let use_wzry = cfg.protocol == "wzry";

    let endpoint = if use_wzry {
        let (wsock, _) = BatchedWzrySocket::new(raw_sock, true, true, None, None)?;
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(qcfg),
            wsock,
            quinn::default_runtime().ok_or_else(|| anyhow!("no async runtime"))?,
        )?
    } else {
        Endpoint::new(
            EndpointConfig::default(),
            Some(qcfg),
            raw_sock,
            quinn::default_runtime().ok_or_else(|| anyhow!("no async runtime"))?,
        )?
    };

    tracing::info!(
        "hysteria-rs server listening on {} (protocol={}, fec={}, multi_thread={})",
        listen_addr,
        cfg.protocol,
        cfg.fec,
        cfg.multi_thread
    );

    while let Some(incoming) = endpoint.accept().await {
        let cfg = cfg.clone();
        let brutal = brutal.clone();
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    let remote = conn.remote_address();
                    if let Err(e) = handle_client(conn, cfg, brutal).await {
                        tracing::info!("client {} disconnected: {}", remote, e);
                    }
                }
                Err(e) => tracing::debug!("incoming handshake error: {}", e),
            }
        });
    }
    Ok(())
}

async fn handle_client(conn: Connection, cfg: ServerConfig, brutal: Arc<BrutalFactory>) -> Result<()> {
    let remote = conn.remote_address();
    // First bi-stream is control handshake.
    let (mut ctrl_send, mut ctrl_recv) = conn.accept_bi().await?;
    let mut type_b = [0u8; 1];
    ctrl_recv.read_exact(&mut type_b).await?;
    if type_b[0] != STREAM_CTRL {
        anyhow::bail!("first stream must be control stream");
    }
    let (cli_tx_bps, cli_rx_bps, auth) = read_client_hello(&mut ctrl_recv).await?;
    if !cfg.auth_str.is_empty() && auth != cfg.auth_str.as_bytes() {
        let _ = write_server_hello(&mut ctrl_send, false, 0, 0).await;
        anyhow::bail!("auth rejected");
    }
    let mut srv_tx_bps = cli_rx_bps;
    if cfg.up_mbps > 0 {
        srv_tx_bps = srv_tx_bps.min(cfg.up_mbps * 1_000_000 / 8);
    }
    let mut srv_rx_bps = cli_tx_bps;
    if cfg.down_mbps > 0 {
        srv_rx_bps = srv_rx_bps.min(cfg.down_mbps * 1_000_000 / 8);
    }
    brutal.on_client_negotiated(srv_tx_bps);
    struct ClientGuard(Arc<BrutalFactory>);
    impl Drop for ClientGuard {
        fn drop(&mut self) {
            self.0.on_client_disconnected();
        }
    }
    let _client_guard = ClientGuard(brutal.clone());
    write_server_hello(&mut ctrl_send, true, srv_tx_bps, srv_rx_bps).await?;
    let _ = ctrl_send.finish();
    tracing::info!(
        "client {} connected (srv_tx={:.1} Mbps, srv_rx={:.1} Mbps, fec={}, mtu={}, cwnd_mult={:.2}, ack_th={})",
        remote,
        srv_tx_bps as f64 * 8.0 / 1e6,
        srv_rx_bps as f64 * 8.0 / 1e6,
        cfg.fec,
        cfg.initial_mtu,
        cfg.cwnd_mult,
        cfg.ack_threshold
    );

    // Spawn 0-RTT UDP datagram handler
    let udp_conn = conn.clone();
    let use_fec = cfg.fec;
    let idle_timeout = Duration::from_secs(cfg.udp_idle_timeout);
    let udp_task = tokio::spawn(async move {
        run_server_udp(udp_conn, use_fec, idle_timeout).await;
    });

    // Accept TCP proxy streams
    loop {
        let (send, mut recv) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(e) => {
                udp_task.abort();
                return Err(e.into());
            }
        };
        tokio::spawn(async move {
            let mut tb = [0u8; 1];
            if let Err(e) = recv.read_exact(&mut tb).await {
                tracing::debug!("accept_bi read type failed: {}", e);
                return;
            }
            if tb[0] != STREAM_TCP {
                tracing::debug!("accept_bi unexpected stream type: {}", tb[0]);
                return;
            }
            let (host, port) = match read_tcp_request(&mut recv).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!("read_tcp_request failed: {}", e);
                    return;
                }
            };
            tracing::debug!("TCP -> {}:{}", host, port);
            let mut target = match TcpStream::connect((host.as_str(), port)).await {
                Ok(s) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                Err(e) => {
                    tracing::debug!("TCP connect {}:{} failed: {}", host, port, e);
                    return;
                }
            };
            let mut qstream = tokio::io::join(recv, send);
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut qstream,
                &mut target,
                128 * 1024,
                128 * 1024,
            )
            .await;
        });
    }
}

struct UdpSession {
    sock: Arc<UdpSocket>,
    last: Arc<Mutex<Instant>>,
}

async fn run_server_udp(conn: Connection, use_fec: bool, idle_timeout: Duration) {
    let sessions: Arc<Mutex<HashMap<u32, UdpSession>>> = Arc::new(Mutex::new(HashMap::new()));
    let fec_enc = Arc::new(Mutex::new(FecEncoder::default()));
    let fec_notify = Arc::new(Notify::new());
    let mut fec_dec = FecDecoder::default();
    let mut defragger = Defragger::default();

    // Lazy FEC flush timer: sleeps indefinitely when no UDP shards are pending (0% idle CPU).
    let flush_task = if use_fec {
        let enc = fec_enc.clone();
        let notify = fec_notify.clone();
        let c = conn.clone();
        Some(tokio::spawn(async move {
            loop {
                notify.notified().await;
                loop {
                    tokio::time::sleep(Duration::from_millis(8)).await;
                    let ps = enc.lock().await.flush_if_due(Instant::now());
                    if ps.is_empty() {
                        break;
                    }
                    for p in ps {
                        let _ = c.send_datagram(p.into());
                    }
                }
            }
        }))
    } else {
        None
    };

    // Idle session cleanup loop
    let cleanup_sessions = sessions.clone();
    let cleanup_task = tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(5));
        loop {
            iv.tick().await;
            let now = Instant::now();
            let mut map = cleanup_sessions.lock().await;
            let mut drop_ids = Vec::new();
            for (&id, s) in map.iter() {
                if let Ok(last) = s.last.try_lock() {
                    if now.duration_since(*last) > idle_timeout {
                        drop_ids.push(id);
                    }
                }
            }
            for id in drop_ids {
                map.remove(&id);
            }
        }
    });

    while let Ok(dgram) = conn.read_datagram().await {
        let payloads: Vec<Vec<u8>> = if use_fec {
            fec_dec.feed(&dgram)
        } else {
            vec![dgram.to_vec()]
        };
        for pl in payloads {
            let Some(msg) = UdpPacket::decode(&pl) else {
                continue;
            };
            let Some(msg) = defragger.feed(msg) else {
                continue;
            };
            let sid = msg.session_id;
            let sock = {
                let mut map = sessions.lock().await;
                if let Some(s) = map.get(&sid) {
                    *s.last.lock().await = Instant::now();
                    s.sock.clone()
                } else {
                    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
                    let Ok(std_sock) = UdpSocket::bind(bind).await else {
                        continue;
                    };
                    let sock = Arc::new(std_sock);
                    let last = Arc::new(Mutex::new(Instant::now()));
                    map.insert(
                        sid,
                        UdpSession {
                            sock: sock.clone(),
                            last: last.clone(),
                        },
                    );
                    // Spawn read loop for this 0-RTT UDP session
                    let rsock = sock.clone();
                    let rconn = conn.clone();
                    let renc = fec_enc.clone();
                    let rnotify = fec_notify.clone();
                    let rsessions = sessions.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 4096];
                        loop {
                            let (n, raddr) = match rsock.recv_from(&mut buf).await {
                                Ok(v) => v,
                                Err(_) => break,
                            };
                            *last.lock().await = Instant::now();
                            let reply = UdpPacket {
                                session_id: sid,
                                msg_id: 0,
                                frag_id: 0,
                                frag_count: 1,
                                host: raddr.ip().to_string(),
                                port: raddr.port(),
                                data: buf[..n].to_vec(),
                            };
                            let max_dg = rconn.max_datagram_size().unwrap_or(1180);
                            let budget = if use_fec {
                                max_dg.saturating_sub(FEC_MAX_OVERHEAD)
                            } else {
                                max_dg
                            };
                            if let Ok(frags) = fragment_udp(&reply, budget) {
                                for f in frags {
                                    if use_fec {
                                        let (dp, ps) = renc.lock().await.push(&f);
                                        if rconn.send_datagram(dp.into()).is_err() {
                                            rsessions.lock().await.remove(&sid);
                                            return;
                                        }
                                        for p in ps {
                                            let _ = rconn.send_datagram(p.into());
                                        }
                                        rnotify.notify_one();
                                    } else if rconn.send_datagram(f.into()).is_err() {
                                        rsessions.lock().await.remove(&sid);
                                        return;
                                    }
                                }
                            }
                        }
                        rsessions.lock().await.remove(&sid);
                    });
                    sock
                }
            };
            let _ = sock.send_to(&msg.data, (msg.host.as_str(), msg.port)).await;
        }
    }

    cleanup_task.abort();
    if let Some(ft) = flush_task {
        ft.abort();
    }
}
