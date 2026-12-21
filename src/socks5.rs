use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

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
        // RFC 1929 Username/Password subnegotiation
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

    if client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await
        .is_err()
    {
        return;
    }

    let hello_buf = BytesMut::with_capacity(2048);
    if !read_and_forward_hello(&mut client, &mut remote, hello_buf, state.current_mode()).await {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
}
