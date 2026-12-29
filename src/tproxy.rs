use crate::client::HyClient;
use anyhow::Result;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const SO_ORIGINAL_DST: libc::c_int = 80;
const IP_TRANSPARENT: libc::c_int = 19;
const IP_RECVORIGDSTADDR: libc::c_int = 20;

fn normalize(s: &str) -> Result<SocketAddr> {
    if s.starts_with(':') {
        Ok(format!("0.0.0.0{}", s).parse()?)
    } else {
        Ok(s.parse()?)
    }
}

#[cfg(target_os = "linux")]
fn get_original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    let fd = stream.as_raw_fd();
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    let port = u16::from_be(addr.sin_port);
    Some(SocketAddr::new(IpAddr::V4(ip), port))
}

pub async fn run_redirect_tcp(client: Arc<HyClient>, listen: String) -> Result<()> {
    let addr = normalize(&listen)?;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("TCP Redirect listening on {}", addr);
    loop {
        let (mut stream, _src) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let c = client.clone();
        tokio::spawn(async move {
            #[cfg(target_os = "linux")]
            let Some(dst) = get_original_dst(&stream) else {
                return;
            };
            #[cfg(not(target_os = "linux"))]
            let dst: SocketAddr = return;
            let host = dst.ip().to_string();
            let port = dst.port();
            let Ok((send, recv)) = c.dial_tcp(&host, port).await else {
                return;
            };
            let mut qstream = tokio::io::join(recv, send);
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut stream,
                &mut qstream,
                128 * 1024,
                128 * 1024,
            )
            .await;
        });
    }
}

fn split_host_port(s: &str) -> Result<(String, u16)> {
    let idx = s
        .rfind(':')
        .ok_or_else(|| anyhow::anyhow!("invalid remote address: {}", s))?;
    let host = s[..idx].trim_matches(|c| c == '[' || c == ']').to_string();
    let port: u16 = s[idx + 1..].parse()?;
    Ok((host, port))
}

pub async fn run_relay_tcp(
    client: Arc<HyClient>,
    listen: String,
    remote: String,
    timeout_sec: u64,
) -> Result<()> {
    let addr = normalize(&listen)?;
    let (rhost, rport) = split_host_port(&remote)?;
    let listener = TcpListener::bind(addr).await?;
    let idle = Duration::from_secs(timeout_sec.max(30));
    tracing::info!("TCP Relay listening on {} -> {}:{}", addr, rhost, rport);
    loop {
        let (mut stream, src) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let c = client.clone();
        let h = rhost.clone();
        tokio::spawn(async move {
            let (send, recv) = match c.dial_tcp(&h, rport).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!("relay_tcp {} -> {}:{} dial failed: {}", src, h, rport, e);
                    return;
                }
            };
            let mut qstream = tokio::io::join(recv, send);
            let _ = tokio::time::timeout(
                idle,
                tokio::io::copy_bidirectional_with_sizes(
                    &mut stream,
                    &mut qstream,
                    128 * 1024,
                    128 * 1024,
                ),
            )
            .await;
        });
    }
}

#[cfg(target_os = "linux")]
fn set_int_sockopt(fd: libc::c_int, level: libc::c_int, opt: libc::c_int, val: libc::c_int) -> std::io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn recv_tproxy_udp(sock: &UdpSocket, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr, SocketAddr)> {
    let fd = sock.as_raw_fd();
    let mut src_ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut cmsg_buf = [0u8; 256];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len() as _,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut src_ss as *mut libc::sockaddr_storage).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1 as _;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let src = unsafe { SockAddr::new(src_ss, msg.msg_namelen) }
        .as_socket()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad src addr"))?;

    let mut dst = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_IP && (*cmsg).cmsg_type == IP_RECVORIGDSTADDR {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in;
                let sa = std::ptr::read_unaligned(data);
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                let port = u16::from_be(sa.sin_port);
                dst = Some(SocketAddr::new(IpAddr::V4(ip), port));
                break;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    let dst = dst.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "missing IP_RECVORIGDSTADDR")
    })?;
    Ok((n as usize, src, dst))
}

#[cfg(target_os = "linux")]
pub async fn run_tproxy_udp(client: Arc<HyClient>, listen: String, timeout_sec: u64) -> Result<()> {
    let addr = normalize(&listen)?;
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    set_int_sockopt(sock.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1)?;
    set_int_sockopt(sock.as_raw_fd(), libc::SOL_IP, IP_RECVORIGDSTADDR, 1)?;
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    let listener = UdpSocket::from_std(sock.into())?;
    let timeout = Duration::from_secs(timeout_sec.max(30));
    tracing::info!("UDP TPROXY listening on {}", addr);

    let mut buf = vec![0u8; 4096];
    loop {
        listener.readable().await?;
        let (n, src, dst) = match listener.try_io(tokio::io::Interest::READABLE, || {
            recv_tproxy_udp(&listener, &mut buf)
        }) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            continue;
        }
        let first_pkt = buf[..n].to_vec();
        let c = client.clone();
        tokio::spawn(async move {
            // Bind transparent UDP socket to original destination to receive/reply for this flow.
            let Ok(lsock) = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) else {
                return;
            };
            let _ = lsock.set_reuse_address(true);
            if set_int_sockopt(lsock.as_raw_fd(), libc::SOL_IP, IP_TRANSPARENT, 1).is_err() {
                return;
            }
            let _ = lsock.set_nonblocking(true);
            if lsock.bind(&SockAddr::from(dst)).is_err() {
                return;
            }
            if lsock.connect(&SockAddr::from(src)).is_err() {
                return;
            }
            let Ok(local_udp) = UdpSocket::from_std(lsock.into()) else {
                return;
            };
            let Ok(mut hy_udp) = c.dial_udp().await else {
                return;
            };
            let dst_host = dst.ip().to_string();
            let dst_port = dst.port();
            let _ = hy_udp.send_to(&first_pkt, &dst_host, dst_port).await;

            // Per-session independent buffer (compile-time race-free!).
            let mut local_buf = vec![0u8; 4096];
            loop {
                tokio::select! {
                    res = tokio::time::timeout(timeout, local_udp.recv(&mut local_buf)) => {
                        match res {
                            Ok(Ok(rn)) if rn > 0 => {
                                if hy_udp.send_to(&local_buf[..rn], &dst_host, dst_port).await.is_err() {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    msg = hy_udp.recv_from() => {
                        let Some(msg) = msg else { break; };
                        if local_udp.send(&msg.data).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
    }
}

#[cfg(not(target_os = "linux"))]
pub async fn run_tproxy_udp(_client: Arc<HyClient>, _listen: String, _timeout_sec: u64) -> Result<()> {
    anyhow::bail!("UDP TPROXY is Linux-only")
}
