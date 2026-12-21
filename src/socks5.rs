use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::tls_split::send_with_mode;
use crate::{connect_with_failover, tune_socket, ProxyState, MAX_HELLO_BYTES};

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
    let mut buf = [0u8; 260];
    if client.read_exact(&mut buf[..2]).await.is_err() || buf[0] != 0x05 {
        return;
    }
    let nmethods = buf[1] as usize;
    if client.read_exact(&mut buf[..nmethods]).await.is_err() {
        return;
    }
    if client.write_all(&[0x05, 0x00]).await.is_err() {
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
        // UDP ASSOCIATE for WebRTC / voice traffic
        let Ok(udp) = UdpSocket::bind("127.0.0.1:0").await else { return };
        let Ok(local_addr) = udp.local_addr() else { return };
        let p_bytes = local_addr.port().to_be_bytes();
        let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, p_bytes[0], p_bytes[1]];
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
                        if src.ip().is_loopback() && n > 10 && rbuf[2] == 0x00 {
                            client_udp_addr = Some(src);
                            if let Some((target, header_len)) = parse_socks5_udp_header(&rbuf[..n]) {
                                let _ = udp.send_to(&rbuf[header_len..n], target).await;
                            }
                        } else if let Some(c_addr) = client_udp_addr {
                            if let SocketAddr::V4(v4) = src {
                                let mut pkt = Vec::with_capacity(10 + n);
                                pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                                pkt.extend_from_slice(&v4.ip().octets());
                                pkt.extend_from_slice(&v4.port().to_be_bytes());
                                pkt.extend_from_slice(&rbuf[..n]);
                                let _ = udp.send_to(&pkt, c_addr).await;
                            }
                        }
                    }
                }
            }
        }
        return;
    }

    if cmd != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return;
    }

    let Ok(ips) = state.resolver.resolve(&host).await else {
        let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return;
    };
    let Some((mut remote, good_ip)) = connect_with_failover(&ips, port).await else {
        let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return;
    };
    state.resolver.promote_ip(&host, good_ip).await;

    if client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await.is_err() {
        return;
    }

    let mut hello_buf = BytesMut::with_capacity(2048);
    if client.read_buf(&mut hello_buf).await.unwrap_or(0) > 0 {
        if hello_buf.len() <= MAX_HELLO_BYTES && hello_buf.len() >= 5 && hello_buf[0] == 0x16 && hello_buf[1] == 0x03 {
            if send_with_mode(&mut remote, &hello_buf, state.mode).await.is_err() {
                return;
            }
        } else if remote.write_all(&hello_buf).await.is_err() {
            return;
        }
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
}

fn parse_socks5_udp_header(pkt: &[u8]) -> Option<(SocketAddr, usize)> {
    if pkt.len() < 10 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some((SocketAddr::new(IpAddr::V4(ip), port), 10))
        }
        _ => None,
    }
}
