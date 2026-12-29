use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::Rng;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::fmt::{self, Debug};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use tokio::io::unix::AsyncFd;

pub const WZRY_UP_HDR: usize = 22;
pub const WZRY_DOWN_HDR: usize = 14;
const BATCH_SIZE: usize = 64;
const MAX_WIRE_PKT: usize = 2048;

pub fn create_udp_socket(bind_addr: SocketAddr, buf_size: usize) -> io::Result<UdpSocket> {
    let domain = if bind_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if bind_addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_recv_buffer_size(buf_size);
    let _ = sock.set_send_buffer_size(buf_size);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(bind_addr))?;
    Ok(sock.into())
}

struct HeaderState {
    up_seq: u16,
    up_sess_id: [u8; 3],
    dn_tick: u8,
    dn_seq: u16,
    dn_sess_tok: [u8; 5],
    rng_state: u64, // fast xorshift64* (no lock contention, zero syscall!)
}

impl HeaderState {
    fn new() -> Self {
        let mut rng = rand::thread_rng();
        let mut up_sess_id = [0u8; 3];
        let mut dn_sess_tok = [0u8; 5];
        rng.fill(&mut up_sess_id);
        rng.fill(&mut dn_sess_tok);
        let seed: u64 = rng.gen::<u64>() | 1;
        Self {
            up_seq: rng.gen(),
            up_sess_id,
            dn_tick: rng.gen(),
            dn_seq: rng.gen(),
            dn_sess_tok,
            rng_state: seed,
        }
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        (x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 32) as u32
    }

    #[inline]
    fn write_up(&mut self, dst: &mut [u8]) {
        dst[0] = 0x00;
        dst[1] = 0x2d;
        dst[2] = 0xc1;
        dst[3] = 0x5b;
        dst[4..8].copy_from_slice(&self.next_u32().to_le_bytes());
        dst[8..10].copy_from_slice(&self.up_seq.to_le_bytes());
        self.up_seq = self.up_seq.wrapping_add(1);
        dst[10] = 0xb7;
        dst[11] = 0x6a;
        dst[12] = 0x17;
        dst[13] = 0xf4;
        dst[14] = 0x00;
        dst[15] = 0x2f;
        dst[16] = 0x00;
        dst[17] = 0x00;
        dst[18..21].copy_from_slice(&self.up_sess_id);
        dst[21] = 0x00;
    }

    #[inline]
    fn write_down(&mut self, dst: &mut [u8]) {
        dst[0] = 0x00;
        dst[1] = 0x0b;
        dst[2] = 0x00;
        dst[3] = 0x00;
        dst[4] = self.next_u32() as u8;
        dst[5] = self.dn_tick;
        self.dn_tick = self.dn_tick.wrapping_add(2);
        dst[6..8].copy_from_slice(&self.dn_seq.to_le_bytes());
        self.dn_seq = self.dn_seq.wrapping_add(1);
        dst[8] = 0x01;
        dst[9..14].copy_from_slice(&self.dn_sess_tok);
    }
}

/// Batched sendmmsg/recvmmsg AsyncUdpSocket supporting:
/// - `wzry` asymmetric dynamic framing (22B up / 14B down) without falling back to per-packet sendto
/// - Zero-header mode (for `udp` with port hopping)
/// - Seamless destination port hopping on the client side
pub struct BatchedWzrySocket {
    io: Arc<AsyncFd<UdpSocket>>,
    is_server: bool,
    enable_wzry: bool,
    write_hdr: usize,
    read_hdr: usize,
    hdr: Mutex<HeaderState>,
    recv_buf: Mutex<Vec<u8>>,
    write_would_block: Arc<AtomicBool>,
    // Optional client-side port hopping targets
    hop_targets: Option<Vec<SocketAddr>>,
    hop_idx: Arc<AtomicUsize>,
    reported_peer: Option<SocketAddr>,
    local_is_v6: bool,
    is_connected: bool,
}

impl Debug for BatchedWzrySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchedWzrySocket")
            .field("is_server", &self.is_server)
            .field("enable_wzry", &self.enable_wzry)
            .field("write_hdr", &self.write_hdr)
            .field("read_hdr", &self.read_hdr)
            .field("is_connected", &self.is_connected)
            .finish()
    }
}

impl BatchedWzrySocket {
    pub fn new(
        sock: UdpSocket,
        is_server: bool,
        enable_wzry: bool,
        hop_targets: Option<Vec<SocketAddr>>,
        reported_peer: Option<SocketAddr>,
    ) -> io::Result<(Arc<Self>, Arc<AtomicUsize>)> {
        let local_is_v6 = sock.local_addr()?.is_ipv6();
        let (write_hdr, read_hdr) = if !enable_wzry {
            (0, 0)
        } else if is_server {
            (WZRY_DOWN_HDR, WZRY_UP_HDR)
        } else {
            (WZRY_UP_HDR, WZRY_DOWN_HDR)
        };
        let hop_idx = Arc::new(AtomicUsize::new(0));
        if let Some(ref targets) = hop_targets {
            if !targets.is_empty() {
                hop_idx.store(rand::thread_rng().gen_range(0..targets.len()), Ordering::Relaxed);
            }
        }
        // When port hopping is disabled on the client, connect() the UDP socket so
        // Linux skips per-packet route lookups and destination address copies on TX.
        let mut is_connected = false;
        if !is_server && hop_targets.is_none() {
            if let Some(peer) = reported_peer {
                let norm = if local_is_v6 {
                    match peer {
                        SocketAddr::V4(v4) => {
                            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
                        }
                        v6 => v6,
                    }
                } else {
                    peer
                };
                if sock.connect(norm).is_ok() {
                    is_connected = true;
                    tracing::debug!("BatchedWzrySocket connected to {} (fast TX path)", norm);
                }
            }
        }
        let s = Arc::new(Self {
            io: Arc::new(AsyncFd::new(sock)?),
            is_server,
            enable_wzry,
            write_hdr,
            read_hdr,
            hdr: Mutex::new(HeaderState::new()),
            recv_buf: Mutex::new(vec![0u8; BATCH_SIZE * MAX_WIRE_PKT]),
            write_would_block: Arc::new(AtomicBool::new(false)),
            hop_targets,
            hop_idx: hop_idx.clone(),
            reported_peer,
            local_is_v6,
            is_connected,
        });
        Ok((s, hop_idx))
    }

    fn normalize_dest(&self, addr: SocketAddr) -> SocketAddr {
        if self.local_is_v6 {
            match addr {
                SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
                v6 => v6,
            }
        } else {
            addr
        }
    }

    fn effective_dest(&self, orig: SocketAddr) -> SocketAddr {
        let d = if let Some(ref targets) = self.hop_targets {
            if !targets.is_empty() {
                targets[self.hop_idx.load(Ordering::Relaxed) % targets.len()]
            } else {
                orig
            }
        } else {
            orig
        };
        self.normalize_dest(d)
    }

    #[cfg(target_os = "linux")]
    fn send_batch_linux(&self, transmit: &Transmit) -> io::Result<()> {
        let seg_size = transmit.segment_size.unwrap_or(transmit.contents.len());
        if seg_size == 0 || transmit.contents.is_empty() {
            return Ok(());
        }
        let dest_opt = if self.is_connected {
            None
        } else {
            Some(SockAddr::from(self.effective_dest(transmit.destination)))
        };
        let (msg_name_ptr, msg_namelen) = match dest_opt {
            Some(ref d) => (d.as_ptr() as *mut libc::c_void, d.len() as _),
            None => (std::ptr::null_mut(), 0 as _),
        };
        let total_bytes = transmit.contents.len();
        let total_msgs = (total_bytes + seg_size - 1) / seg_size;
        let fd = self.io.get_ref().as_raw_fd();

        // Zero-copy scatter-gather TX:
        // - `wzry`: iovec[0] points to tiny stack header (14B/22B), iovec[1] points directly into `transmit.contents`
        // - `udp`:  iovec[0] points directly into `transmit.contents` (no header, zero memcpy!)
        let mut msg_offset = 0usize;
        while msg_offset < total_msgs {
            let batch_n = (total_msgs - msg_offset).min(BATCH_SIZE);
            let mut hdr_buf = [0u8; BATCH_SIZE * WZRY_UP_HDR];
            let mut iovecs: [std::mem::MaybeUninit<libc::iovec>; BATCH_SIZE * 2] =
                unsafe { std::mem::MaybeUninit::uninit().assume_init() };
            let mut mmsgs: [std::mem::MaybeUninit<libc::mmsghdr>; BATCH_SIZE] =
                unsafe { std::mem::MaybeUninit::uninit().assume_init() };

            let iov_ptr = iovecs.as_mut_ptr() as *mut libc::iovec;
            if self.enable_wzry {
                {
                    let mut h = self.hdr.lock().unwrap();
                    for i in 0..batch_n {
                        let slot = &mut hdr_buf[i * self.write_hdr..(i + 1) * self.write_hdr];
                        if self.is_server {
                            h.write_down(slot);
                        } else {
                            h.write_up(slot);
                        }
                    }
                }
                for i in 0..batch_n {
                    let start = (msg_offset + i) * seg_size;
                    let end = (start + seg_size).min(total_bytes);
                    let chunk = &transmit.contents[start..end];
                    let hdr_slice = &mut hdr_buf[i * self.write_hdr..(i + 1) * self.write_hdr];
                    iovecs[i * 2].write(libc::iovec {
                        iov_base: hdr_slice.as_mut_ptr() as *mut libc::c_void,
                        iov_len: self.write_hdr as _,
                    });
                    iovecs[i * 2 + 1].write(libc::iovec {
                        iov_base: chunk.as_ptr() as *mut libc::c_void,
                        iov_len: chunk.len() as _,
                    });
                    let mut mh: libc::msghdr = unsafe { std::mem::zeroed() };
                    mh.msg_name = msg_name_ptr;
                    mh.msg_namelen = msg_namelen;
                    mh.msg_iov = unsafe { iov_ptr.add(i * 2) };
                    mh.msg_iovlen = 2 as _;
                    mmsgs[i].write(libc::mmsghdr {
                        msg_hdr: mh,
                        msg_len: 0,
                    });
                }
            } else {
                for i in 0..batch_n {
                    let start = (msg_offset + i) * seg_size;
                    let end = (start + seg_size).min(total_bytes);
                    let chunk = &transmit.contents[start..end];
                    iovecs[i].write(libc::iovec {
                        iov_base: chunk.as_ptr() as *mut libc::c_void,
                        iov_len: chunk.len() as _,
                    });
                    let mut mh: libc::msghdr = unsafe { std::mem::zeroed() };
                    mh.msg_name = msg_name_ptr;
                    mh.msg_namelen = msg_namelen;
                    mh.msg_iov = unsafe { iov_ptr.add(i) };
                    mh.msg_iovlen = 1 as _;
                    mmsgs[i].write(libc::mmsghdr {
                        msg_hdr: mh,
                        msg_len: 0,
                    });
                }
            }

            let mmsg_ptr = mmsgs.as_mut_ptr() as *mut libc::mmsghdr;
            let mut sent = 0usize;
            while sent < batch_n {
                let rc = unsafe {
                    libc::sendmmsg(
                        fd,
                        mmsg_ptr.add(sent),
                        (batch_n - sent) as libc::c_uint,
                        libc::MSG_DONTWAIT as _,
                    )
                };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if (sent > 0 || msg_offset > 0) && err.kind() == io::ErrorKind::WouldBlock {
                        return Ok(());
                    }
                    return Err(err);
                }
                if rc == 0 {
                    return if sent > 0 || msg_offset > 0 {
                        Ok(())
                    } else {
                        Err(io::Error::from(io::ErrorKind::WouldBlock))
                    };
                }
                sent += rc as usize;
            }
            msg_offset += batch_n;
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn recv_batch_linux(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        let cap = bufs.len().min(meta.len()).min(BATCH_SIZE);
        if cap == 0 {
            return Ok(0);
        }
        let mut recv_buf = self.recv_buf.lock().unwrap();
        let needed = cap * MAX_WIRE_PKT;
        if recv_buf.len() < needed {
            recv_buf.resize(needed, 0);
        }
        let mut addrs: [libc::sockaddr_storage; BATCH_SIZE] = unsafe { std::mem::zeroed() };
        let mut iovecs: [std::mem::MaybeUninit<libc::iovec>; BATCH_SIZE] =
            unsafe { std::mem::MaybeUninit::uninit().assume_init() };
        let mut mmsgs: [std::mem::MaybeUninit<libc::mmsghdr>; BATCH_SIZE] =
            unsafe { std::mem::MaybeUninit::uninit().assume_init() };

        let iov_ptr = iovecs.as_mut_ptr() as *mut libc::iovec;
        for i in 0..cap {
            let base = i * MAX_WIRE_PKT;
            iovecs[i].write(libc::iovec {
                iov_base: recv_buf[base..].as_mut_ptr() as *mut libc::c_void,
                iov_len: MAX_WIRE_PKT as _,
            });
            let mut h: libc::msghdr = unsafe { std::mem::zeroed() };
            h.msg_name = (&mut addrs[i] as *mut libc::sockaddr_storage).cast();
            h.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
            h.msg_iov = unsafe { iov_ptr.add(i) };
            h.msg_iovlen = 1 as _;
            mmsgs[i].write(libc::mmsghdr {
                msg_hdr: h,
                msg_len: 0,
            });
        }

        let fd = self.io.get_ref().as_raw_fd();
        let mmsg_ptr = mmsgs.as_mut_ptr() as *mut libc::mmsghdr;
        let rc = unsafe {
            libc::recvmmsg(
                fd,
                mmsg_ptr,
                cap as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let got = rc as usize;
        let mut out_idx = 0usize;
        for i in 0..got {
            let m = unsafe { mmsgs[i].assume_init_ref() };
            let n = m.msg_len as usize;
            if n <= self.read_hdr {
                continue;
            }
            let base = i * MAX_WIRE_PKT;
            let payload_len = (n - self.read_hdr).min(bufs[out_idx].len());
            bufs[out_idx][..payload_len].copy_from_slice(
                &recv_buf[base + self.read_hdr..base + self.read_hdr + payload_len],
            );
            let addr = if let Some(rep) = self.reported_peer {
                rep
            } else {
                let nlen = m
                    .msg_hdr
                    .msg_namelen
                    .min(std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t);
                sockaddr_to_std(&addrs[i], nlen)
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
            };
            meta[out_idx] = RecvMeta {
                addr,
                len: payload_len,
                stride: payload_len,
                ecn: None,
                dst_ip: None,
            };
            out_idx += 1;
        }
        Ok(out_idx)
    }
}

#[cfg(target_os = "linux")]
fn sockaddr_to_std(ss: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    let sa = unsafe { SockAddr::new(*ss, len) };
    sa.as_socket()
}

struct BatchedPoller {
    io: Arc<AsyncFd<UdpSocket>>,
    write_would_block: Arc<AtomicBool>,
}

impl Debug for BatchedPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchedPoller").finish()
    }
}

impl UdpPoller for BatchedPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.io.poll_write_ready(cx))?;
            if self.write_would_block.swap(false, Ordering::AcqRel) {
                // Re-arm epoll after a real WouldBlock instead of busy-spinning.
                guard.clear_ready();
                continue;
            }
            guard.retain_ready();
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncUdpSocket for BatchedWzrySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(BatchedPoller {
            io: self.io.clone(),
            write_would_block: self.write_would_block.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            match self.send_batch_linux(transmit) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.write_would_block.store(true, Ordering::Release);
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                }
                Err(e) => Err(e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = transmit;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "BatchedWzrySocket requires Linux",
            ))
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        #[cfg(target_os = "linux")]
        loop {
            let mut guard = ready!(self.io.poll_read_ready(cx))?;
            match self.recv_batch_linux(bufs, meta) {
                Ok(0) => {
                    // All packets in batch were malformed/too short; loop to drain or hit WouldBlock.
                    continue;
                }
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    // Clear readiness AND loop so poll_read_ready(cx) re-registers the waker.
                    guard.clear_ready();
                    continue;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (cx, bufs, meta);
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "BatchedWzrySocket requires Linux",
            )))
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.get_ref().local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        BATCH_SIZE
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

/// Parses `"host:port"` or `"host:p1,p2-p3,p4"` into resolved SocketAddrs.
pub fn parse_server_addrs(addr: &str) -> anyhow::Result<(String, Vec<SocketAddr>, bool)> {
    let idx = addr
        .rfind(':')
        .ok_or_else(|| anyhow::anyhow!("invalid server address: {}", addr))?;
    let host = addr[..idx].trim_matches(|c| c == '[' || c == ']').to_string();
    let port_part = &addr[idx + 1..];
    let is_multi = port_part.contains(',') || port_part.contains('-');
    let mut ports = Vec::new();
    for piece in port_part.split(',') {
        if let Some((a, b)) = piece.split_once('-') {
            let mut s: u16 = a.parse()?;
            let mut e: u16 = b.parse()?;
            if s > e {
                std::mem::swap(&mut s, &mut e);
            }
            for p in s..=e {
                ports.push(p);
            }
        } else {
            ports.push(piece.parse()?);
        }
    }
    if ports.is_empty() {
        anyhow::bail!("no ports in address {}", addr);
    }
    use std::net::ToSocketAddrs;
    let resolved_ip = (host.as_str(), ports[0])
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve {}", host))?
        .ip();
    let addrs = ports
        .into_iter()
        .map(|p| SocketAddr::new(resolved_ip, p))
        .collect();
    Ok((host, addrs, is_multi))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wzry_header_constants_and_dynamic_fields() {
        let mut h = HeaderState::new();
        let mut u1 = [0u8; WZRY_UP_HDR];
        let mut u2 = [0u8; WZRY_UP_HDR];
        h.write_up(&mut u1);
        h.write_up(&mut u2);
        assert_eq!(&u1[0..4], &[0x00, 0x2d, 0xc1, 0x5b]);
        assert_eq!(&u1[10..15], &[0xb7, 0x6a, 0x17, 0xf4, 0x00]);
        assert_eq!(u1[15], 0x2f);
        assert_eq!(&u1[16..18], &[0x00, 0x00]);
        assert_eq!(u1[21], 0x00);
        assert_eq!(&u1[18..21], &u2[18..21]);
        assert_ne!(&u1[4..8], &u2[4..8]);
        let s1 = u16::from_le_bytes([u1[8], u1[9]]);
        let s2 = u16::from_le_bytes([u2[8], u2[9]]);
        assert_eq!(s2, s1.wrapping_add(1));

        let mut d1 = [0u8; WZRY_DOWN_HDR];
        let mut d2 = [0u8; WZRY_DOWN_HDR];
        h.write_down(&mut d1);
        h.write_down(&mut d2);
        assert_eq!(&d1[0..4], &[0x00, 0x0b, 0x00, 0x00]);
        assert_eq!(d1[8], 0x01);
        assert_eq!(d2[5], d1[5].wrapping_add(2));
        assert_eq!(&d1[9..14], &d2[9..14]);
        let ds1 = u16::from_le_bytes([d1[6], d1[7]]);
        let ds2 = u16::from_le_bytes([d2[6], d2[7]]);
        assert_eq!(ds2, ds1.wrapping_add(1));
    }

    #[test]
    fn parse_multi_ports() {
        let (h, addrs, multi) = parse_server_addrs("127.0.0.1:67,68,123,2000-2002").unwrap();
        assert_eq!(h, "127.0.0.1");
        assert!(multi);
        let ports: Vec<u16> = addrs.iter().map(|a| a.port()).collect();
        assert_eq!(ports, vec![67, 68, 123, 2000, 2001, 2002]);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wzry_poll_recv_rearms_after_wouldblock() {
        let s_raw = create_udp_socket("127.0.0.1:0".parse().unwrap(), 256 * 1024).unwrap();
        let s_addr = s_raw.local_addr().unwrap();
        let c_raw = create_udp_socket("127.0.0.1:0".parse().unwrap(), 256 * 1024).unwrap();
        let (srv, _) = BatchedWzrySocket::new(s_raw, true, true, None, None).unwrap();
        let (cli, _) = BatchedWzrySocket::new(c_raw, false, true, None, Some(s_addr)).unwrap();

        // First poll must register waker and return Pending when empty.
        let srv_r = srv.clone();
        let recv_task = tokio::spawn(async move {
            std::future::poll_fn(|cx| {
                let mut b0 = [0u8; 2048];
                let mut bufs = [IoSliceMut::new(&mut b0)];
                let mut meta = [RecvMeta {
                    addr: s_addr,
                    len: 0,
                    stride: 0,
                    ecn: None,
                    dst_ip: None,
                }];
                match srv_r.poll_recv(cx, &mut bufs, &mut meta) {
                    Poll::Ready(Ok(n)) => Poll::Ready((n, b0[..meta[0].len].to_vec())),
                    Poll::Ready(Err(e)) => panic!("poll_recv error: {}", e),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let payload = b"hello-wzry-batch".to_vec();
        let tx = Transmit {
            destination: s_addr,
            ecn: None,
            contents: &payload,
            segment_size: Some(payload.len()),
            src_ip: None,
        };
        cli.try_send(&tx).unwrap();

        let (n, got) = tokio::time::timeout(std::time::Duration::from_secs(2), recv_task)
            .await
            .expect("recv timed out (lost wakeup!)")
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(got, payload);
    }
}
