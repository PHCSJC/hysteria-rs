use crate::brutal::BrutalFactory;
use crate::config::ClientConfig;
use crate::fec::{FecDecoder, FecEncoder, FEC_MAX_OVERHEAD};
use crate::protocol::{
    fragment_udp, read_server_hello, write_client_hello, write_tcp_request, Defragger, UdpPacket,
    STREAM_CTRL,
};
use crate::wzry_udp::{create_udp_socket, parse_server_addrs, BatchedWzrySocket};
use anyhow::{anyhow, Context, Result};
use quinn::{ClientConfig as QuinnClientConfig, Connection, Endpoint, EndpointConfig, TransportConfig};
use rand::Rng;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::collections::HashMap;
use std::fs::File;
use std::io::BufReader;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex, Notify};

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_config(cfg: &ClientConfig) -> Result<rustls::ClientConfig> {
    let mut tls = if cfg.insecure {
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        if !cfg.ca.is_empty() {
            let mut r = BufReader::new(File::open(&cfg.ca).context("open ca cert")?);
            for c in rustls_pemfile::certs(&mut r) {
                roots.add(c?)?;
            }
        }
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    tls.alpn_protocols = vec![cfg.alpn.as_bytes().to_vec()];
    Ok(tls)
}

struct ActiveConn {
    _endpoint: Endpoint,
    conn: Connection,
    fec_enc: Arc<Mutex<FecEncoder>>,
    fec_notify: Arc<Notify>,
    udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpPacket>>>>,
}

pub struct HyClient {
    cfg: ClientConfig,
    host: String,
    addrs: Vec<SocketAddr>,
    is_multi: bool,
    active: Mutex<Option<Arc<ActiveConn>>>,
    next_udp_id: AtomicU32,
}

impl HyClient {
    pub async fn new(cfg: ClientConfig) -> Result<Arc<Self>> {
        let (host, addrs, is_multi) = parse_server_addrs(&cfg.server)?;
        let c = Arc::new(Self {
            cfg,
            host,
            addrs,
            is_multi,
            active: Mutex::new(None),
            next_udp_id: AtomicU32::new(rand::random::<u32>().max(1)),
        });
        c.connect_with_retry().await?;
        Ok(c)
    }

    async fn connect_with_retry(&self) -> Result<Arc<ActiveConn>> {
        let mut tries = 0i32;
        loop {
            tries += 1;
            match self.connect_once().await {
                Ok(ac) => {
                    *self.active.lock().await = Some(ac.clone());
                    return Ok(ac);
                }
                Err(e) => {
                    tracing::error!("connect failed (try {}): {}", tries, e);
                    if self.cfg.retry >= 0 && tries > self.cfg.retry {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_secs(self.cfg.retry_interval)).await;
                }
            }
        }
    }

    async fn get_conn(&self) -> Result<Arc<ActiveConn>> {
        {
            let guard = self.active.lock().await;
            if let Some(ref ac) = *guard {
                if ac.conn.close_reason().is_none() {
                    return Ok(ac.clone());
                }
            }
        }
        self.connect_with_retry().await
    }

    async fn connect_once(&self) -> Result<Arc<ActiveConn>> {
        let tls = build_tls_config(&self.cfg)?;
        let up_bps = self.cfg.up_mbps.max(1) * 1_000_000 / 8;
        let down_bps = self.cfg.down_mbps.max(1) * 1_000_000 / 8;

        let brutal = Arc::new(BrutalFactory::new(up_bps, self.cfg.cwnd_mult));
        let mut tc = TransportConfig::default();
        tc.stream_receive_window(self.cfg.recv_window_conn.into());
        tc.receive_window(self.cfg.recv_window.into());
        tc.send_window(u64::from(self.cfg.recv_window));
        tc.keep_alive_interval(Some(Duration::from_secs(10)));
        tc.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));
        tc.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        tc.datagram_send_buffer_size(4 * 1024 * 1024);
        tc.congestion_controller_factory(brutal.clone());
        if self.cfg.initial_mtu >= 1200 {
            tc.initial_mtu(self.cfg.initial_mtu);
        }
        if self.cfg.ack_threshold > 0 {
            let mut ack_cfg = quinn::AckFrequencyConfig::default();
            ack_cfg.ack_eliciting_threshold(quinn::VarInt::from_u32(self.cfg.ack_threshold.min(64) as u32));
            ack_cfg.max_ack_delay(Some(Duration::from_millis(10)));
            tc.ack_frequency_config(Some(ack_cfg));
        }
        if self.cfg.disable_mtu_discovery {
            tc.mtu_discovery_config(None);
        }

        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
        let mut qcfg = QuinnClientConfig::new(Arc::new(quic_crypto));
        qcfg.transport_config(Arc::new(tc));

        let primary_addr = self.addrs[0];
        let bind_addr = if primary_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let raw_sock = create_udp_socket(bind_addr, self.cfg.socket_buffer)?;
        let use_wzry = self.cfg.protocol == "wzry";

        let (endpoint, hop_idx_opt): (Endpoint, Option<Arc<AtomicUsize>>) =
            if use_wzry || self.is_multi {
                let targets = if self.is_multi {
                    Some(self.addrs.clone())
                } else {
                    None
                };
                let (wsock, hop_idx) = BatchedWzrySocket::new(
                    raw_sock,
                    false,
                    use_wzry,
                    targets,
                    Some(primary_addr),
                )?;
                let ep = Endpoint::new_with_abstract_socket(
                    EndpointConfig::default(),
                    None,
                    wsock,
                    quinn::default_runtime().ok_or_else(|| anyhow!("no async runtime"))?,
                )?;
                (ep, if self.is_multi { Some(hop_idx) } else { None })
            } else {
                let ep = Endpoint::new(
                    EndpointConfig::default(),
                    None,
                    raw_sock,
                    quinn::default_runtime().ok_or_else(|| anyhow!("no async runtime"))?,
                )?;
                (ep, None)
            };

        let sni = if !self.cfg.server_name.is_empty() {
            self.cfg.server_name.clone()
        } else {
            self.host.clone()
        };
        let conn = endpoint.connect_with(qcfg, primary_addr, &sni)?.await?;

        // Control stream handshake
        let (mut ctrl_send, mut ctrl_recv) = conn.open_bi().await?;
        let mut init = vec![STREAM_CTRL];
        tokio::io::AsyncWriteExt::write_all(&mut ctrl_send, &init).await?;
        init.clear();
        write_client_hello(&mut ctrl_send, up_bps, down_bps, self.cfg.auth_str.as_bytes()).await?;
        let (ok, srv_tx, srv_rx) = read_server_hello(&mut ctrl_recv).await?;
        if !ok {
            anyhow::bail!("server rejected authentication");
        }
        let _ = ctrl_send.finish();
        if srv_rx > 0 {
            brutal.set_bps(srv_rx);
        }

        // Spawn port hopping ticker (zero-drop destination rotation)
        if let Some(hop_idx) = hop_idx_opt {
            let n_ports = self.addrs.len();
            let hop_iv = Duration::from_secs(self.cfg.hop_interval.max(8));
            let c_watch = conn.clone();
            tokio::spawn(async move {
                let mut iv = tokio::time::interval(hop_iv);
                iv.tick().await;
                loop {
                    tokio::select! {
                        _ = iv.tick() => {
                            let next = rand::thread_rng().gen_range(0..n_ports);
                            hop_idx.store(next, Ordering::Relaxed);
                        }
                        _ = c_watch.closed() => break,
                    }
                }
            });
        }

        let fec_enc = Arc::new(Mutex::new(FecEncoder::default()));
        let fec_notify = Arc::new(Notify::new());
        let udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpPacket>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let use_fec = self.cfg.fec;

        // Spawn datagram reader task
        {
            let rconn = conn.clone();
            let rsess = udp_sessions.clone();
            tokio::spawn(async move {
                let mut fec_dec = FecDecoder::default();
                let mut defragger = Defragger::default();
                while let Ok(dg) = rconn.read_datagram().await {
                    let payloads = if use_fec {
                        fec_dec.feed(&dg)
                    } else {
                        vec![dg.to_vec()]
                    };
                    for pl in payloads {
                        let Some(msg) = UdpPacket::decode(&pl) else {
                            continue;
                        };
                        let Some(msg) = defragger.feed(msg) else {
                            continue;
                        };
                        let tx_opt = rsess.lock().await.get(&msg.session_id).cloned();
                        if let Some(tx) = tx_opt {
                            let _ = tx.try_send(msg);
                        }
                    }
                }
            });
        }

        // Lazy FEC flush task: sleeps indefinitely when no UDP shards are pending (0% idle CPU).
        if use_fec {
            let enc = fec_enc.clone();
            let notify = fec_notify.clone();
            let fconn = conn.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = notify.notified() => {
                            loop {
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_millis(8)) => {
                                        let ps = enc.lock().await.flush_if_due(std::time::Instant::now());
                                        if ps.is_empty() {
                                            break;
                                        }
                                        for p in ps {
                                            let _ = fconn.send_datagram(p.into());
                                        }
                                    }
                                    _ = fconn.closed() => return,
                                }
                            }
                        }
                        _ = fconn.closed() => break,
                    }
                }
            });
        }

        tracing::info!(
            "connected to {} (protocol={}, multi_port={}, fec={}, srv_tx={:.1}Mbps)",
            self.cfg.server,
            self.cfg.protocol,
            self.is_multi,
            self.cfg.fec,
            srv_tx as f64 * 8.0 / 1e6
        );
        Ok(Arc::new(ActiveConn {
            _endpoint: endpoint,
            conn,
            fec_enc,
            fec_notify,
            udp_sessions,
        }))
    }

    pub async fn dial_tcp(&self, host: &str, port: u16) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        let ac = self.get_conn().await?;
        let (mut send, recv) = ac.conn.open_bi().await?;
        tracing::debug!("dial TCP -> {}:{}", host, port);
        write_tcp_request(&mut send, host, port).await?;
        Ok((send, recv))
    }

    /// 0-RTT UDP session: picks session_id locally without any server round trip!
    pub async fn dial_udp(&self) -> Result<HyUdpSession> {
        let ac = self.get_conn().await?;
        let mut sid = 0u32;
        while sid == 0 {
            sid = self.next_udp_id.fetch_add(1, Ordering::Relaxed);
        }
        let (tx, rx) = mpsc::channel(1024);
        ac.udp_sessions.lock().await.insert(sid, tx);
        Ok(HyUdpSession {
            session_id: sid,
            ac,
            rx,
            use_fec: self.cfg.fec,
        })
    }
}

pub struct HyUdpSession {
    pub session_id: u32,
    ac: Arc<ActiveConn>,
    rx: mpsc::Receiver<UdpPacket>,
    use_fec: bool,
}

impl HyUdpSession {
    pub async fn send_to(&self, data: &[u8], host: &str, port: u16) -> Result<()> {
        let pkt = UdpPacket {
            session_id: self.session_id,
            msg_id: 0,
            frag_id: 0,
            frag_count: 1,
            host: host.to_string(),
            port,
            data: data.to_vec(),
        };
        let max_dg = self.ac.conn.max_datagram_size().unwrap_or(1180);
        let budget = if self.use_fec {
            max_dg.saturating_sub(FEC_MAX_OVERHEAD)
        } else {
            max_dg
        };
        for f in fragment_udp(&pkt, budget)? {
            if self.use_fec {
                let (dp, ps) = self.ac.fec_enc.lock().await.push(&f);
                self.ac.conn.send_datagram(dp.into())?;
                for p in ps {
                    let _ = self.ac.conn.send_datagram(p.into());
                }
                self.ac.fec_notify.notify_one();
            } else {
                self.ac.conn.send_datagram(f.into())?;
            }
        }
        Ok(())
    }

    pub async fn recv_from(&mut self) -> Option<UdpPacket> {
        self.rx.recv().await
    }
}

impl Drop for HyUdpSession {
    fn drop(&mut self) {
        let map = self.ac.udp_sessions.clone();
        let sid = self.session_id;
        tokio::spawn(async move {
            map.lock().await.remove(&sid);
        });
    }
}
