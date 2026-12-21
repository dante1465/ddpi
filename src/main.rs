#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod auto;
mod discord;
mod doh;
mod socks5;
mod tls_split;
mod tray;
mod updater;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use crate::doh::DohResolver;
use crate::tls_split::{parse_connect_target, send_with_mode, SplitMode, DEFAULT_TLS_CHUNK_SIZE};

const VERSION: &str = "1.2";
const DEFAULT_SOCKS_PORT: u16 = 1080;

const LISTEN_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 8888;
const MAX_HELLO_BYTES: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_SHUTDOWN: Duration = Duration::from_secs(5 * 60);
const PREWARM_HOSTS: &[&str] = &[
    "discord.com",
    "gateway.discord.gg",
    "cdn.discordapp.com",
    "media.discordapp.net",
];

pub struct ProxyState {
    pub resolver: DohResolver,
    pub mode: SplitMode,
    active_sockets: AtomicUsize,
    total_connections: AtomicU64,
    started_at: Instant,
    shutting_down: AtomicBool,
    pub shutdown_notify: Notify,
    activity_notify: Notify,
}

impl ProxyState {
    fn new(mode: SplitMode) -> Arc<Self> {
        Arc::new(Self {
            resolver: DohResolver::new(512),
            mode,
            active_sockets: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            started_at: Instant::now(),
            shutting_down: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            activity_notify: Notify::new(),
        })
    }

    fn trigger_shutdown(&self) {
        if !self.shutting_down.swap(true, Ordering::SeqCst) {
            discord::ensure_discord_fail_open();
            self.shutdown_notify.notify_waiters();
        }
    }
}

struct SocketGuard(Arc<ProxyState>);
impl SocketGuard {
    fn new(state: Arc<ProxyState>) -> Self {
        state.active_sockets.fetch_add(1, Ordering::Relaxed);
        state.activity_notify.notify_one();
        Self(state)
    }
}
impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.0.active_sockets.fetch_sub(1, Ordering::Relaxed);
        self.0.activity_notify.notify_one();
    }
}

fn tune_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock_ref.set_tcp_keepalive(&keepalive);
    let _ = sock_ref.set_recv_buffer_size(64 * 1024);
    let _ = sock_ref.set_send_buffer_size(64 * 1024);
}

pub async fn connect_with_failover(ips: &[IpAddr], port: u16) -> Option<(TcpStream, IpAddr)> {
    let mut backoff_ms = 20u64;
    for attempt in 0..2 {
        for &ip in ips {
            let addr = SocketAddr::new(ip, port);
            if let Ok(Ok(stream)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                tune_socket(&stream);
                return Some((stream, ip));
            }
        }
        if attempt == 0 {
            let jitter = (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos() as u64)
                .unwrap_or(0))
                % 15;
            tokio::time::sleep(Duration::from_millis(backoff_ms + jitter)).await;
            backoff_ms *= 2;
        }
    }
    None
}

async fn handle_client(mut client: TcpStream, state: Arc<ProxyState>) {
    let _guard = SocketGuard::new(state.clone());
    tune_socket(&client);

    let mut req_buf = BytesMut::with_capacity(2048);

    let header_end = loop {
        match tokio::time::timeout(HELLO_TIMEOUT, client.read_buf(&mut req_buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(_)) => {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
                if req_buf.len() > 8192 {
                    return;
                }
            }
        }
    };

    let header_bytes = req_buf.split_to(header_end + 4);
    let header_str = String::from_utf8_lossy(&header_bytes[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_str = parts.next().unwrap_or("");

    if method == "GET" && target_str == "/__health" {
        let (cache_size, cache_hits, cache_misses) = state.resolver.stats().await;
        let body = serde_json::json!({
            "status": "ok",
            "uptimeSec": state.started_at.elapsed().as_secs(),
            "activeSockets": state.active_sockets.load(Ordering::Relaxed),
            "totalConnections": state.total_connections.load(Ordering::Relaxed),
            "cacheSize": cache_size,
            "cacheHits": cache_hits,
            "cacheMisses": cache_misses,
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return;
    }

    if method == "POST" && target_str == "/__shutdown" {
        let mut has_origin = false;
        let mut has_control = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                if key == "origin" {
                    has_origin = true;
                } else if key == "x-proxy-control" && v.trim() == "shutdown" {
                    has_control = true;
                }
            }
        }
        if !has_origin && has_control {
            let body = r#"{"status":"shutting_down"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = client.write_all(resp.as_bytes()).await;
            state.trigger_shutdown();
            return;
        }
    }

    if method != "CONNECT" {
        let _ = client
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nOK\n")
            .await;
        return;
    }

    state.total_connections.fetch_add(1, Ordering::Relaxed);
    let Some((host, port)) = parse_connect_target(target_str) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return;
    };

    let Ok(ips) = state.resolver.resolve(&host).await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };

    let Some((mut remote, good_ip)) = connect_with_failover(&ips, port).await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    state.resolver.promote_ip(&host, good_ip).await;

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    let mut hello_buf = req_buf;
    loop {
        if hello_buf.len() >= 5 {
            if hello_buf[0] != 0x16 || hello_buf[1] != 0x03 {
                if remote.write_all(&hello_buf).await.is_err() {
                    return;
                }
                break;
            }
            let record_len = u16::from_be_bytes([hello_buf[3], hello_buf[4]]) as usize;
            if 5 + record_len > MAX_HELLO_BYTES {
                if remote.write_all(&hello_buf).await.is_err() {
                    return;
                }
                break;
            }
            if hello_buf.len() >= 5 + record_len {
                if send_with_mode(&mut remote, &hello_buf, state.mode).await.is_err() {
                    return;
                }
                break;
            }
        }
        if hello_buf.len() > MAX_HELLO_BYTES {
            if remote.write_all(&hello_buf).await.is_err() {
                return;
            }
            break;
        }
        match tokio::time::timeout(HELLO_TIMEOUT, client.read_buf(&mut hello_buf)).await {
            Ok(Ok(0)) => return,
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => return,
        }
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
}

async fn send_control(port: u16, req: &str) -> Option<String> {
    let addr: SocketAddr = format!("{LISTEN_HOST}:{port}").parse().ok()?;
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    text.split("\r\n\r\n").nth(1).map(|s| s.to_string())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("ddpi {VERSION}");
        std::process::exit(0);
    }

    if args.iter().any(|a| a == "--update") {
        match updater::run_self_update(VERSION) {
            Ok(msg) => {
                println!("{msg}");
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("Update failed: {err}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--install-shortcut") {
        discord::ensure_desktop_shortcut();
        println!("Desktop shortcut checked/created.");
        std::process::exit(0);
    }

    let mut port = DEFAULT_PORT;
    let mut socks_port = DEFAULT_SOCKS_PORT;
    let mut chunk_size = DEFAULT_TLS_CHUNK_SIZE;
    let mut mode_arg: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            if let Ok(p) = args[i + 1].parse::<u16>() {
                if p > 0 {
                    port = p;
                }
            }
            i += 2;
            continue;
        }
        if args[i] == "--socks-port" && i + 1 < args.len() {
            if let Ok(p) = args[i + 1].parse::<u16>() {
                if p > 0 {
                    socks_port = p;
                }
            }
            i += 2;
            continue;
        }
        if args[i] == "--chunk-size" && i + 1 < args.len() {
            if let Ok(c) = args[i + 1].parse::<usize>() {
                chunk_size = c.clamp(8, 256);
            }
            i += 2;
            continue;
        }
        if args[i] == "--mode" && i + 1 < args.len() {
            mode_arg = Some(args[i + 1].clone());
            i += 2;
            continue;
        }
        i += 1;
    }

    if args.iter().any(|a| a == "--status") {
        if let Some(body) = send_control(port, "GET /__health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await {
            println!("{body}");
            std::process::exit(0);
        }
        println!(r#"{{"status":"stopped"}}"#);
        std::process::exit(1);
    }

    if args.iter().any(|a| a == "--stop") {
        let req = "POST /__shutdown HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Proxy-Control: shutdown\r\nConnection: close\r\n\r\n";
        if send_control(port, req).await.is_some() {
            println!("Proxy stopped cleanly.");
        } else {
            println!("Proxy is not running.");
        }
        std::process::exit(0);
    }

    let no_launch = args.iter().any(|a| a == "--no-launch");
    let browser_mode = args.iter().any(|a| a == "--browser");
    let auto_mode = args.iter().any(|a| a == "--auto");
    let no_tray = args.iter().any(|a| a == "--no-tray");
    discord::ensure_discord_fail_open();
    if !no_launch {
        discord::ensure_desktop_shortcut();
    }

    let listener = match TcpListener::bind(format!("{LISTEN_HOST}:{port}")).await {
        Ok(l) => l,
        Err(_) => {
            if let Some(body) = send_control(port, "GET /__health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await {
                if body.contains(r#""status":"ok""#) {
                    if browser_mode {
                        discord::launch_browser_isolated(port);
                    } else if !no_launch {
                        discord::launch_discord_clean(false, port);
                    }
                    return;
                }
            }
            match TcpListener::bind(format!("{LISTEN_HOST}:0")).await {
                Ok(l) => l,
                Err(_) => return,
            }
        }
    };

    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let temp_resolver = DohResolver::new(32);
    let chosen_mode = if let Some(ref m) = mode_arg {
        SplitMode::from_str_name(m, chunk_size)
    } else if auto_mode {
        auto::discover_best_mode(&temp_resolver).await
    } else {
        auto::load_cached_mode().unwrap_or(SplitMode::RecordSplit(chunk_size))
    };

    let state = ProxyState::new(chosen_mode);

    if let Ok(socks_listener) = TcpListener::bind(format!("{LISTEN_HOST}:{socks_port}")).await {
        let s = state.clone();
        tokio::spawn(async move {
            socks5::run_socks5_server(socks_listener, s).await;
        });
    }

    if !no_tray && !no_launch {
        tray::spawn_tray(state.clone(), bound_port);
    }

    for &host in PREWARM_HOSTS {
        let s = state.clone();
        tokio::spawn(async move {
            let _ = s.resolver.resolve(host).await;
        });
    }

    if browser_mode {
        discord::launch_browser_isolated(bound_port);
    } else if !no_launch {
        discord::launch_discord_clean(true, bound_port);
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = s.shutdown_notify.notified() => break,
                    _ = tokio::time::sleep(IDLE_SHUTDOWN) => {
                        if s.active_sockets.load(Ordering::Relaxed) == 0 {
                            s.trigger_shutdown();
                            break;
                        }
                    }
                    _ = s.activity_notify.notified() => {}
                }
            }
        });
    }

    let sig_state = state.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        sig_state.trigger_shutdown();
    });

    loop {
        tokio::select! {
            _ = state.shutdown_notify.notified() => break,
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let s = state.clone();
                    tokio::spawn(async move {
                        handle_client(stream, s).await;
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_and_bad_connect_integration() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = ProxyState::new(SplitMode::RecordSplit(DEFAULT_TLS_CHUNK_SIZE));
        let srv_state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = srv_state.shutdown_notify.notified() => break,
                    res = listener.accept() => {
                        if let Ok((stream, _)) = res {
                            let s = srv_state.clone();
                            tokio::spawn(async move { handle_client(stream, s).await; });
                        }
                    }
                }
            }
        });

        let mut s1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s1.write_all(b"GET /__health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut resp = String::new();
        s1.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains(r#""status":"ok""#));

        let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s2.write_all(b"CONNECT badhost:99999 HTTP/1.1\r\nHost: badhost:99999\r\n\r\n").await.unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.contains("400 Bad Request"));

        state.trigger_shutdown();
    }
}
