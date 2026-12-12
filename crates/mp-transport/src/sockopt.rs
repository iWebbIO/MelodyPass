//! Socket options (socket2) and Happy Eyeballs (RFC 8305) TCP dialing.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use mp_common::{Destination, MpError, Result};
use mp_config::schema::{HappyEyeballsConfig, SockOptConfig};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::debug;

/// Apply socket options from `SockOptConfig` to a `socket2::Socket`.
pub fn apply_tcp_sockopt(socket: &Socket, opt: &SockOptConfig, is_listener: bool) -> Result<()> {
    socket.set_nodelay(true)?;
    if is_listener {
        socket.set_reuse_address(true)?;
    }
    if opt.v6only {
        let _ = socket.set_only_v6(true);
    }

    // TCP keepalive
    let idle = opt.tcp_keep_alive_idle.unwrap_or(0);
    let interval = opt.tcp_keep_alive_interval.unwrap_or(0);
    if idle > 0 || interval > 0 {
        let mut ka = TcpKeepalive::new();
        if idle > 0 {
            ka = ka.with_time(Duration::from_secs(idle as u64));
        }
        if interval > 0 {
            ka = ka.with_interval(Duration::from_secs(interval as u64));
        }
        let _ = socket.set_tcp_keepalive(&ka);
    }

    // Platform-specific options (Linux SO_MARK, SO_BINDTODEVICE)
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        if let Some(mark) = opt.mark {
            if mark > 0 {
                if let Err(e) = socket.set_mark(mark as u32) {
                    debug!("SO_MARK({mark}) failed (may require CAP_NET_ADMIN): {e}");
                }
            }
        }
        if let Some(ref iface) = opt.interface {
            if !iface.is_empty() {
                if let Err(e) = socket.bind_device(Some(iface.as_bytes())) {
                    debug!("SO_BINDTODEVICE({iface}) failed: {e}");
                }
            }
        }
    }

    // TCP Fast Open & TPROXY hints (best-effort; kernel support varies)
    if let Some(ref tfo) = opt.tcp_fast_open {
        let enabled =
            tfo.as_bool().unwrap_or(false) || tfo.as_i64().map(|n| n > 0).unwrap_or(false);
        if enabled {
            debug!("TCP Fast Open requested (is_listener={is_listener})");
        }
    }
    if let Some(ref tproxy) = opt.tproxy {
        if tproxy.eq_ignore_ascii_case("tproxy") || tproxy.eq_ignore_ascii_case("redirect") {
            debug!("TPROXY mode requested: {tproxy}");
        }
    }

    Ok(())
}

/// Apply socket options to a UDP `socket2::Socket`.
pub fn apply_udp_sockopt(socket: &Socket, opt: &SockOptConfig, is_listener: bool) -> Result<()> {
    if is_listener {
        socket.set_reuse_address(true)?;
    }
    if opt.v6only {
        let _ = socket.set_only_v6(true);
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        if let Some(mark) = opt.mark {
            if mark > 0 {
                if let Err(e) = socket.set_mark(mark as u32) {
                    debug!("UDP SO_MARK({mark}) failed: {e}");
                }
            }
        }
        if let Some(ref iface) = opt.interface {
            if !iface.is_empty() {
                if let Err(e) = socket.bind_device(Some(iface.as_bytes())) {
                    debug!("UDP SO_BINDTODEVICE({iface}) failed: {e}");
                }
            }
        }
    }

    Ok(())
}

/// Bind a `tokio::net::TcpListener` with `SockOptConfig` applied.
pub fn bind_tcp_listener(addr: SocketAddr, sockopt: Option<&SockOptConfig>) -> Result<TcpListener> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    if let Some(opt) = sockopt {
        apply_tcp_sockopt(&socket, opt, true)?;
    } else {
        let _ = socket.set_nodelay(true);
    }
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    let std_listener: std::net::TcpListener = socket.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Bind a `tokio::net::UdpSocket` with `SockOptConfig` applied.
pub fn bind_udp_socket(addr: SocketAddr, sockopt: Option<&SockOptConfig>) -> Result<UdpSocket> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    if let Some(opt) = sockopt {
        apply_udp_sockopt(&socket, opt, true)?;
    } else {
        socket.set_reuse_address(true)?;
    }
    socket.bind(&addr.into())?;
    let std_udp: std::net::UdpSocket = socket.into();
    Ok(UdpSocket::from_std(std_udp)?)
}

/// Dial a single `SocketAddr` over TCP with optional `SockOptConfig` and `send_through` bind IP.
pub async fn dial_tcp_addr(
    addr: SocketAddr,
    sockopt: Option<&SockOptConfig>,
    send_through: Option<&str>,
) -> Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_nonblocking(true)?;
    if let Some(opt) = sockopt {
        apply_tcp_sockopt(&socket, opt, false)?;
    } else {
        let _ = socket.set_nodelay(true);
    }

    if let Some(bind_ip_str) = send_through {
        let trimmed = bind_ip_str.trim();
        if !trimmed.is_empty() && trimmed != "0.0.0.0" && trimmed != "::" {
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let compatible = matches!(
                    (ip, addr),
                    (IpAddr::V4(_), SocketAddr::V4(_)) | (IpAddr::V6(_), SocketAddr::V6(_))
                );
                if compatible {
                    socket.bind(&SocketAddr::new(ip, 0).into())?;
                }
            }
        }
    }

    let std_stream = match socket.connect(&addr.into()) {
        Ok(()) => socket,
        Err(e) if is_in_progress(&e) => socket,
        Err(e) => return Err(MpError::Io(e)),
    };

    let tcp_stream = TcpStream::from_std(std_stream.into())?;
    tcp_stream.writable().await?;
    if let Some(err) = tcp_stream.take_error()? {
        return Err(MpError::Io(err));
    }
    Ok(tcp_stream)
}

fn is_in_progress(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(unix)]
    {
        // EINPROGRESS = 115 on Linux, 36 on macOS/BSD
        if let Some(code) = err.raw_os_error() {
            if code == 115 || code == 36 {
                return true;
            }
        }
    }
    false
}

/// Resolve a `Destination` into candidate `SocketAddr`s.
pub async fn resolve_destination(dest: &Destination) -> Result<Vec<SocketAddr>> {
    if let Some(sa) = dest.to_socket_addr() {
        return Ok(vec![sa]);
    }
    let host_port = dest.host_port();
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&host_port)
        .await
        .map_err(|e| MpError::Dns(format!("failed to resolve '{host_port}': {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(MpError::Dns(format!(
            "no addresses resolved for '{host_port}'"
        )));
    }
    Ok(addrs)
}

/// Order candidate addresses according to RFC 8305 Happy Eyeballs interleaving.
pub fn sort_happy_eyeballs(addrs: &[SocketAddr], cfg: &HappyEyeballsConfig) -> Vec<SocketAddr> {
    let mut v6: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv6()).collect();
    let mut v4: Vec<SocketAddr> = addrs.iter().copied().filter(|a| a.is_ipv4()).collect();
    let interleave = cfg.interleave.unwrap_or(1).max(1) as usize;

    let (primary, secondary) = if cfg.prioritize_ipv6 {
        (&mut v6, &mut v4)
    } else {
        (&mut v4, &mut v6)
    };

    let mut out = Vec::with_capacity(addrs.len());
    let mut p_idx = 0;
    let mut s_idx = 0;
    while p_idx < primary.len() || s_idx < secondary.len() {
        for _ in 0..interleave {
            if p_idx < primary.len() {
                out.push(primary[p_idx]);
                p_idx += 1;
            }
        }
        if s_idx < secondary.len() {
            out.push(secondary[s_idx]);
            s_idx += 1;
        }
    }
    out
}

/// Dial multiple candidate addresses concurrently using Happy Eyeballs staggering.
pub async fn happy_eyeballs_dial(
    addrs: &[SocketAddr],
    sockopt: Option<&SockOptConfig>,
    send_through: Option<&str>,
) -> Result<TcpStream> {
    if addrs.is_empty() {
        return Err(MpError::Transport("no addresses to dial".into()));
    }
    if addrs.len() == 1 {
        return dial_tcp_addr(addrs[0], sockopt, send_through).await;
    }

    let he_cfg = sockopt
        .and_then(|s| s.happy_eyeballs.as_ref())
        .cloned()
        .unwrap_or(HappyEyeballsConfig {
            prioritize_ipv6: false,
            try_delay_ms: Some(250),
            interleave: Some(1),
            max_concurrent_try: Some(4),
        });

    let ordered = sort_happy_eyeballs(addrs, &he_cfg);
    let delay = Duration::from_millis(he_cfg.try_delay_ms.unwrap_or(250));
    let max_concurrent = he_cfg.max_concurrent_try.unwrap_or(4).max(1) as usize;

    let mut set = tokio::task::JoinSet::new();
    let mut iter = ordered.into_iter();
    let mut last_err: Option<MpError> = None;

    // Launch first attempt immediately
    if let Some(first) = iter.next() {
        let opt = sockopt.cloned();
        let st = send_through.map(|s| s.to_string());
        set.spawn(async move { dial_tcp_addr(first, opt.as_ref(), st.as_deref()).await });
    }

    loop {
        tokio::select! {
            res = set.join_next(), if !set.is_empty() => {
                match res {
                    Some(Ok(Ok(stream))) => {
                        set.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(e))) => {
                        last_err = Some(e);
                        if let Some(next_addr) = iter.next() {
                            let opt = sockopt.cloned();
                            let st = send_through.map(|s| s.to_string());
                            set.spawn(async move {
                                dial_tcp_addr(next_addr, opt.as_ref(), st.as_deref()).await
                            });
                        } else if set.is_empty() {
                            return Err(last_err.unwrap_or_else(|| {
                                MpError::Transport("all connection attempts failed".into())
                            }));
                        }
                    }
                    Some(Err(join_err)) => {
                        last_err = Some(MpError::Transport(join_err.to_string()));
                        if set.is_empty() && iter.len() == 0 {
                            return Err(last_err.unwrap());
                        }
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep(delay), if set.len() < max_concurrent && iter.len() > 0 => {
                if let Some(next_addr) = iter.next() {
                    let opt = sockopt.cloned();
                    let st = send_through.map(|s| s.to_string());
                    set.spawn(async move {
                        dial_tcp_addr(next_addr, opt.as_ref(), st.as_deref()).await
                    });
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| MpError::Transport("all connection attempts failed".into())))
}

/// Resolve and dial a `Destination` over TCP.
pub async fn dial_tcp(
    dest: &Destination,
    sockopt: Option<&SockOptConfig>,
    send_through: Option<&str>,
) -> Result<TcpStream> {
    let addrs = resolve_destination(dest).await?;
    happy_eyeballs_dial(&addrs, sockopt, send_through).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn happy_eyeballs_interleaves_v4_and_v6() {
        let a4_1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
        let a4_2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 0, 0, 1)), 443);
        let a6_1 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);

        let cfg = HappyEyeballsConfig {
            prioritize_ipv6: true,
            try_delay_ms: Some(100),
            interleave: Some(1),
            max_concurrent_try: Some(4),
        };
        let sorted = sort_happy_eyeballs(&[a4_1, a4_2, a6_1], &cfg);
        assert_eq!(sorted, vec![a6_1, a4_1, a4_2]);
    }
}
