use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::{connect_with_failover, read_and_forward_hello, tune_socket, ProxyState};

pub async fn run_socks5_server(listener: TcpListener, state: Arc<ProxyState>) {
    loop {
        tokio::select! {
            _ = state.shutdown_notify.notified() => break,
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let s = state.clone();
                    tokio::spawn(async move {
                        handle_socks5_client(stream, s).await;
                    });
                }
            }
        }
    }
}

async fn handle_socks5_client(mut client: TcpStream, state: Arc<ProxyState>) {
    tune_socket(&client);
    let mut buf = [0u8; 512];
    if client.read_exact(&mut buf[..2]).await.is_err() || buf[0] != 0x05 {
        return;
    }
    let nmethods = buf[1] as usize;
    if client.read_exact(&mut buf[..nmethods]).await.is_err() {
        return;
    }

    if let Some(ref auth) = state.auth {
        if !buf[..nmethods].contains(&0x02) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return;
        }
        if client.write_all(&[0x05, 0x02]).await.is_err() {
            return;
        }
        if client.read_exact(&mut buf[..2]).await.is_err() || buf[0] != 0x01 {
            return;
        }
        let ulen = buf[1] as usize;
        if client.read_exact(&mut buf[..ulen]).await.is_err() {
            return;
        }
        let user = String::from_utf8_lossy(&buf[..ulen]).to_string();
        if client.read_exact(&mut buf[..1]).await.is_err() {
            return;
        }
        let plen = buf[0] as usize;
        if client.read_exact(&mut buf[..plen]).await.is_err() {
            return;
        }
        let pass = String::from_utf8_lossy(&buf[..plen]).to_string();
        if user != auth.user || pass != auth.pass {
            let _ = client.write_all(&[0x01, 0x01]).await;
            return;
        }
        if client.write_all(&[0x01, 0x00]).await.is_err() {
            return;
        }
    } else if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    if client.read_exact(&mut buf[..4]).await.is_err() || buf[0] != 0x05 {
        return;
    }
    let cmd = buf[1];
    let atyp = buf[3];

    let host = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            if client.read_exact(&mut ip).await.is_err() {
                return;
            }
            IpAddr::V4(Ipv4Addr::from(ip)).to_string()
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            if client.read_exact(&mut len_b).await.is_err() {
                return;
            }
            let len = len_b[0] as usize;
            if client.read_exact(&mut buf[..len]).await.is_err() {
                return;
            }
            String::from_utf8_lossy(&buf[..len]).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            if client.read_exact(&mut ip).await.is_err() {
                return;
            }
            IpAddr::V6(ip.into()).to_string()
        }
        _ => return,
    };

    let mut port_b = [0u8; 2];
    if client.read_exact(&mut port_b).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_b);

    if cmd == 0x03 {
        let Ok(peer_ip) = client.peer_addr().map(|a| a.ip()) else {
            return;
        };
        // Bind to 0.0.0.0:0 (or [::]:0) so outbound UDP to external targets works
        let bind_addr = if peer_ip.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(udp) = UdpSocket::bind(bind_addr).await else {
            return;
        };
        let Ok(local_addr) = udp.local_addr() else {
            return;
        };
        let ctrl_ip = client
            .local_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let Some(advertised_ip) = resolve_relay_ip(ctrl_ip, peer_ip) else {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        };
        let reply = encode_socks5_reply(0x00, SocketAddr::new(advertised_ip, local_addr.port()));
        if client.write_all(&reply).await.is_err() {
            return;
        }
        let mut rbuf = vec![0u8; 65535];
        let mut client_udp_addr: Option<SocketAddr> = None;
        loop {
            tokio::select! {
                _ = state.shutdown_notify.notified() => break,
                res = client.read(&mut buf[..1]) => {
                    if matches!(res, Ok(0) | Err(_)) { break; }
                }
                res = udp.recv_from(&mut rbuf) => {
                    if let Ok((n, src)) = res {
                        if src.ip() == peer_ip && n > 10 && rbuf[2] == 0x00 {
                            client_udp_addr = Some(src);
                            if let Some((target, header_len)) = parse_socks5_udp_header(&rbuf[..n], &state.resolver).await {
                                let _ = udp.send_to(&rbuf[header_len..n], target).await;
                            }
                        } else if let Some(c_addr) = client_udp_addr {
                            let pkt = build_socks5_udp_reply(src, &rbuf[..n]);
                            let _ = udp.send_to(&pkt, c_addr).await;
                        }
                    }
                }
            }
        }
        return;
    }

    if cmd != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    }

    let Ok(ips) = state.resolver.resolve(&host).await else {
        let _ = client
            .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    };
    let Some((mut remote, good_ip)) = connect_with_failover(&ips, port).await else {
        let _ = client
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return;
    };
    state.resolver.promote_ip(&host, good_ip).await;

    let bound_addr = remote
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let connect_reply = encode_socks5_reply(0x00, bound_addr);
    if client.write_all(&connect_reply).await.is_err() {
        return;
    }

    let hello_buf = BytesMut::with_capacity(2048);
    if !read_and_forward_hello(
        &mut client,
        &mut remote,
        hello_buf,
        state.mode_for_host(&host),
    )
    .await
    {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
}

pub async fn parse_socks5_udp_header(
    pkt: &[u8],
    resolver: &crate::doh::DohResolver,
) -> Option<(SocketAddr, usize)> {
    if pkt.len() < 10 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), 10))
        }
        0x04 if pkt.len() >= 22 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some((SocketAddr::new(IpAddr::V6(octets.into()), port), 22))
        }
        0x03 => {
            let dlen = pkt[4] as usize;
            if pkt.len() < 5 + dlen + 2 {
                return None;
            }
            let host = std::str::from_utf8(&pkt[5..5 + dlen]).ok()?;
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            let ips = resolver.resolve(host).await.ok()?;
            let ip = *ips.first()?;
            Some((SocketAddr::new(ip, port), 5 + dlen + 2))
        }
        _ => None,
    }
}

pub fn is_ipv6_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80)
}

fn resolve_relay_ip(ctrl_ip: IpAddr, peer_ip: IpAddr) -> Option<IpAddr> {
    if !ctrl_ip.is_unspecified() {
        if !peer_ip.is_loopback() && (ctrl_ip.is_loopback() || is_ipv6_link_local(ctrl_ip)) {
            return None;
        }
        return Some(ctrl_ip);
    }
    if peer_ip.is_loopback() {
        return Some(peer_ip);
    }
    let bind_addr = match peer_ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let sock = std::net::UdpSocket::bind(bind_addr).ok()?;
    sock.connect(SocketAddr::new(peer_ip, 9)).ok()?;
    let local_ip = sock.local_addr().ok()?.ip();
    if local_ip.is_unspecified() || local_ip.is_loopback() || is_ipv6_link_local(local_ip) {
        None
    } else {
        Some(local_ip)
    }
}

fn encode_socks5_reply(rep: u8, addr: SocketAddr) -> Vec<u8> {
    let mut reply = Vec::with_capacity(22);
    reply.extend_from_slice(&[0x05, rep, 0x00]);
    match addr {
        SocketAddr::V4(v4) => {
            let ip = if v4.ip().is_unspecified() {
                std::net::Ipv4Addr::LOCALHOST
            } else {
                *v4.ip()
            };
            reply.push(0x01);
            reply.extend_from_slice(&ip.octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            let ip = if v6.ip().is_unspecified() {
                std::net::Ipv6Addr::LOCALHOST
            } else {
                *v6.ip()
            };
            reply.push(0x04);
            reply.extend_from_slice(&ip.octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    reply
}

fn build_socks5_udp_reply(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(22 + payload.len());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        SocketAddr::V4(v4) => {
            pkt.push(0x01);
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            pkt.push(0x04);
            pkt.extend_from_slice(&v6.ip().octets());
            pkt.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    pkt.extend_from_slice(payload);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn socks5_udp_header_round_trip() {
        let resolver = crate::doh::DohResolver::new(4);
        let addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let pkt = build_socks5_udp_reply(addr, b"hello");
        let (parsed, hlen) = parse_socks5_udp_header(&pkt, &resolver).await.unwrap();
        assert_eq!(parsed, addr);
        assert_eq!(&pkt[hlen..], b"hello");
    }
}
