#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod auto;
mod discord;
mod doh;
mod logger;
mod process;
mod socks5;
mod tls_split;
mod tray;
mod updater;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};

use crate::doh::DohResolver;
use crate::tls_split::{parse_connect_target, send_with_mode, SplitMode, DEFAULT_TLS_CHUNK_SIZE};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_SOCKS_PORT: u16 = 1080;

#[derive(Clone)]
pub struct ProxyAuth {
    pub user: String,
    pub pass: String,
}

impl ProxyAuth {
    pub fn parse(raw: &str) -> Option<Self> {
        let (u, p) = raw.split_once(':')?;
        if u.is_empty() || p.is_empty() {
            return None;
        }
        Some(Self {
            user: u.to_string(),
            pass: p.to_string(),
        })
    }

    pub fn verify_http_basic(&self, header_val: &str) -> bool {
        let Some(b64) = header_val.strip_prefix("Basic ").map(str::trim) else {
            return false;
        };
        let expected = base64_encode(format!("{}:{}", self.user, self.pass).as_bytes());
        b64 == expected
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 3) << 4) | (b1 >> 4)] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((b1 & 0xf) << 2) | (b2 >> 6)] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[b2 & 0x3f] as char
        } else {
            '='
        });
    }
    out
}

pub fn validate_bind_config(host: &str, auth: &Option<ProxyAuth>) -> Result<(), &'static str> {
    let is_loopback = host
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false);
    if !is_loopback && auth.is_none() {
        return Err("Refusing to bind non-loopback --host without --proxy-auth user:pass (or DDPI_PROXY_AUTH)");
    }
    Ok(())
}

const LISTEN_HOST: &str = "127.0.0.1";
const DEFAULT_PORT: u16 = 8888;
const MAX_HELLO_BYTES: usize = 16 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_SHUTDOWN: Duration = Duration::from_secs(5 * 60);
const MAX_CONCURRENT_CONNS: usize = 256;
const PREWARM_HOSTS: &[&str] = &[
    "discord.com",
    "gateway.discord.gg",
    "cdn.discordapp.com",
    "media.discordapp.net",
];

pub struct ProxyState {
    pub resolver: DohResolver,
    mode: RwLock<SplitMode>,
    domain_modes: RwLock<HashMap<String, SplitMode>>,
    network_key: RwLock<String>,
    pub auth: Option<ProxyAuth>,
    active_sockets: AtomicUsize,
    total_connections: AtomicU64,
    consecutive_failures: AtomicUsize,
    rescan_in_progress: AtomicBool,
    started_at: Instant,
    shutting_down: AtomicBool,
    pub shutdown_notify: Notify,
    activity_notify: Notify,
}

impl ProxyState {
    fn new(mode: SplitMode, auth: Option<ProxyAuth>) -> Arc<Self> {
        Arc::new(Self {
            resolver: DohResolver::new(512),
            mode: RwLock::new(mode),
            domain_modes: RwLock::new(HashMap::new()),
            network_key: RwLock::new(auto::local_network_key()),
            auth,
            active_sockets: AtomicUsize::new(0),
            total_connections: AtomicU64::new(0),
            consecutive_failures: AtomicUsize::new(0),
            rescan_in_progress: AtomicBool::new(false),
            started_at: Instant::now(),
            shutting_down: AtomicBool::new(false),
            shutdown_notify: Notify::new(),
            activity_notify: Notify::new(),
        })
    }

    pub fn mode_for_host(&self, host: &str) -> SplitMode {
        if let Ok(g) = self.domain_modes.read() {
            if let Some(&m) = g.get(host) {
                return m;
            }
        }
        self.current_mode()
    }

    pub fn set_mode_for_host(&self, host: &str, mode: SplitMode) {
        if let Ok(mut g) = self.domain_modes.write() {
            g.insert(host.to_string(), mode);
        }
    }

    pub fn handle_network_change(
        &self,
        new_key: &str,
        profile_path: Option<&std::path::Path>,
    ) -> bool {
        let mut k = self.network_key.write().unwrap_or_else(|e| e.into_inner());
        if *k == new_key {
            return false;
        }
        *k = new_key.to_string();
        if let Ok(mut g) = self.domain_modes.write() {
            g.clear();
            let profiles = match profile_path {
                Some(p) => auto::load_domain_profiles_for_key(p, new_key),
                None => auto::load_domain_profiles(),
            };
            for (h, m) in profiles {
                g.insert(h, m);
            }
        }
        let cached = match profile_path {
            Some(p) => auto::load_cached_mode_for_key(p, new_key),
            None => auto::load_cached_mode(),
        };
        self.set_mode(cached.unwrap_or(SplitMode::RecordSplit(DEFAULT_TLS_CHUNK_SIZE)));
        true
    }

    pub fn current_network_key(&self) -> String {
        self.network_key
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn current_mode(&self) -> SplitMode {
        *self.mode.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_mode(&self, new_mode: SplitMode) {
        if let Ok(mut g) = self.mode.write() {
            *g = new_mode;
        }
        auto::save_cached_mode(new_mode);
    }

    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    pub fn record_failure(self: &Arc<Self>, host: &str) {
        let count = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if count >= 5 && !self.rescan_in_progress.swap(true, Ordering::SeqCst) {
            let s = self.clone();
            let scan_key = s.current_network_key();
            let failed_host = host.to_string();
            tokio::spawn(async move {
                let _guard = RescanGuard(s.clone());
                logger::log_error(
                    "auto",
                    "Consecutive failures reached threshold; re-scanning network",
                );
                let best = auto::discover_best_mode(&s.resolver).await;
                if s.current_network_key() == scan_key {
                    s.set_mode(best);
                    s.set_mode_for_host(&failed_host, best);
                }
                s.consecutive_failures.store(0, Ordering::Relaxed);
            });
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Relaxed)
    }

    fn trigger_shutdown(&self) {
        if !self.shutting_down.swap(true, Ordering::SeqCst) {
            discord::restore_discord_settings();
            self.shutdown_notify.notify_waiters();
        }
    }
}

struct RescanGuard(Arc<ProxyState>);
impl Drop for RescanGuard {
    fn drop(&mut self) {
        self.0.rescan_in_progress.store(false, Ordering::SeqCst);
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
            if let Ok(Ok(stream)) =
                tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await
            {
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

pub async fn read_and_forward_hello(
    client: &mut TcpStream,
    remote: &mut TcpStream,
    mut hello_buf: BytesMut,
    mode: SplitMode,
) -> bool {
    loop {
        if hello_buf.len() >= 5 {
            if hello_buf[0] != 0x16 || hello_buf[1] != 0x03 {
                return remote.write_all(&hello_buf).await.is_ok();
            }
            let record_len = u16::from_be_bytes([hello_buf[3], hello_buf[4]]) as usize;
            if 5 + record_len > MAX_HELLO_BYTES {
                return remote.write_all(&hello_buf).await.is_ok();
            }
            if hello_buf.len() >= 5 + record_len {
                return send_with_mode(remote, &hello_buf, mode).await.is_ok();
            }
        }
        if hello_buf.len() > MAX_HELLO_BYTES {
            return remote.write_all(&hello_buf).await.is_ok();
        }
        match tokio::time::timeout(HELLO_TIMEOUT, client.read_buf(&mut hello_buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(_)) => {}
        }
    }
}

async fn handle_client(mut client: TcpStream, state: Arc<ProxyState>) {
    let _guard = SocketGuard::new(state.clone());
    let peer_is_loopback = client
        .peer_addr()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false);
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

    let mut has_origin = false;
    let mut has_control = false;
    let mut proxy_auth_header: Option<&str> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            if key == "origin" {
                has_origin = true;
            } else if key == "x-proxy-control" && v.trim() == "shutdown" {
                has_control = true;
            } else if key == "proxy-authorization" {
                proxy_auth_header = Some(v.trim());
            }
        }
    }

    if peer_is_loopback && method == "GET" && target_str == "/__health" {
        let (cache_size, cache_hits, cache_misses) = state.resolver.stats().await;
        let body = serde_json::json!({
            "status": "ok",
            "version": VERSION,
            "uptimeSec": state.started_at.elapsed().as_secs(),
            "activeSockets": state.active_sockets.load(Ordering::Relaxed),
            "totalConnections": state.total_connections.load(Ordering::Relaxed),
            "activeMode": state.current_mode().as_str(),
            "scanning": state.rescan_in_progress.load(Ordering::Relaxed),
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

    if peer_is_loopback
        && method == "POST"
        && target_str == "/__shutdown"
        && !has_origin
        && has_control
    {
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

    if let Some(ref auth) = state.auth {
        let ok = proxy_auth_header.is_some_and(|h| auth.verify_http_basic(h));
        if !ok {
            let _ = client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"ddpi\"\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
    }

    if method != "CONNECT" {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
        return;
    }

    state.total_connections.fetch_add(1, Ordering::Relaxed);
    let Some((host, port)) = parse_connect_target(target_str) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return;
    };

    let Ok(ips) = state.resolver.resolve(&host).await else {
        state.record_failure(&host);
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };

    let Some((mut remote, good_ip)) = connect_with_failover(&ips, port).await else {
        state.record_failure(&host);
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

    let host_mode = state.mode_for_host(&host);
    if !read_and_forward_hello(&mut client, &mut remote, req_buf, host_mode).await {
        state.record_failure(&host);
        return;
    }

    let mut first_resp = [0u8; 4096];
    match tokio::time::timeout(HELLO_TIMEOUT, remote.read(&mut first_resp)).await {
        Ok(Ok(n)) if n > 0 => {
            // TLS Alert (0x15) is neither a DPI drop/RST nor a successful handshake
            if first_resp[0] != 0x15 {
                state.record_success();
            }
            if client.write_all(&first_resp[..n]).await.is_err() {
                return;
            }
        }
        _ => {
            state.record_failure(&host);
            return;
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

    if args.iter().any(|a| a == "--restore") {
        discord::restore_discord_settings();
        println!("Discord settings restored.");
        std::process::exit(0);
    }

    if args.iter().any(|a| a == "--report") {
        let mode = auto::load_cached_mode()
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| "none".into());
        let log_tail = logger::log_path()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| {
                let lines: Vec<&str> = s.lines().rev().take(30).collect();
                lines.into_iter().rev().collect::<Vec<_>>().join("\n")
            })
            .unwrap_or_else(|| "(no log entries)".into());
        let report = format!(
            "ddpi diagnostic report\nversion: {VERSION}\nos: {}\narch: {}\nnetwork_key: {}\ncached_mode: {mode}\n\n--- recent log ---\n{log_tail}\n",
            std::env::consts::OS,
            std::env::consts::ARCH,
            auto::local_network_key()
        );
        let out_path = std::env::current_dir()
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("ddpi-report.txt");
        let _ = std::fs::write(&out_path, report);
        println!("Diagnostic report written to {}", out_path.display());
        std::process::exit(0);
    }

    let mut host = LISTEN_HOST.to_string();
    let mut port = DEFAULT_PORT;
    let mut socks_port = DEFAULT_SOCKS_PORT;
    let mut chunk_size = DEFAULT_TLS_CHUNK_SIZE;
    let mut mode_arg: Option<String> = None;
    let mut auth_arg: Option<String> = std::env::var("DDPI_PROXY_AUTH").ok();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--host" && i + 1 < args.len() {
            host = args[i + 1].clone();
            i += 2;
            continue;
        }
        if args[i] == "--proxy-auth" && i + 1 < args.len() {
            auth_arg = Some(args[i + 1].clone());
            i += 2;
            continue;
        }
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
        if let Some(body) = send_control(
            port,
            "GET /__health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        {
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

    let auth = auth_arg.as_deref().and_then(ProxyAuth::parse);
    if let Err(msg) = validate_bind_config(&host, &auth) {
        logger::log_error("bind", msg);
        eprintln!("{msg}");
        std::process::exit(1);
    }
    let is_loopback_bind = host
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false);
    if !is_loopback_bind {
        eprintln!("WARNING: ddpi is bound to a non-loopback address with authentication enabled.");
    }

    let no_launch = args.iter().any(|a| a == "--no-launch");
    let browser_mode = args.iter().any(|a| a == "--browser");
    let auto_mode = args.iter().any(|a| a == "--auto");
    let no_tray = args.iter().any(|a| a == "--no-tray");
    // Crash recovery: restore any leftover backup before applying fail-open
    discord::restore_discord_settings();
    discord::ensure_discord_fail_open();
    if !no_launch {
        discord::ensure_desktop_shortcut();
    }

    let listener = match TcpListener::bind(format!("{host}:{port}")).await {
        Ok(l) => l,
        Err(_) => {
            if let Some(body) = send_control(
                port,
                "GET /__health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            {
                if body.contains(r#""status":"ok""#) {
                    if browser_mode {
                        discord::launch_browser_isolated(port);
                    } else if !no_launch {
                        discord::launch_discord_clean(false, port);
                    }
                    return;
                }
            }
            if port == DEFAULT_PORT {
                return;
            }
            match TcpListener::bind(format!("{host}:0")).await {
                Ok(l) => l,
                Err(e) => {
                    logger::log_error("bind", &format!("Failed to bind listener: {e}"));
                    return;
                }
            }
        }
    };

    let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let cached_mode = auto::load_cached_mode();
    let initial_mode = if let Some(ref m) = mode_arg {
        SplitMode::from_str_name(m, chunk_size)
    } else {
        cached_mode.unwrap_or(SplitMode::RecordSplit(chunk_size))
    };

    let state = ProxyState::new(initial_mode, auth.clone());
    for (h, m) in auto::load_domain_profiles() {
        state.set_mode_for_host(&h, m);
    }
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

    if mode_arg.is_none()
        && (auto_mode || cached_mode.is_none() || cached_mode == Some(SplitMode::None))
    {
        let s = state.clone();
        tokio::spawn(async move {
            if !auto_mode
                && cached_mode == Some(SplitMode::None)
                && auto::verify_direct_tls(&s.resolver).await
            {
                return;
            }
            let best = auto::discover_best_mode(&s.resolver).await;
            s.set_mode(best);
        });
    }

    spawn_network_watcher(state.clone(), auto_mode, Duration::from_secs(5), None, None);

    if is_loopback_bind || auth.is_some() {
        if let Ok(socks_listener) = TcpListener::bind(format!("{host}:{socks_port}")).await {
            let s = state.clone();
            tokio::spawn(async move {
                socks5::run_socks5_server(socks_listener, s).await;
            });
        }
    }

    #[cfg(not(target_os = "macos"))]
    if !no_tray {
        tray::spawn_tray(state.clone(), bound_port);
    }

    for &host in PREWARM_HOSTS {
        let s = state.clone();
        tokio::spawn(async move {
            let _ = s.resolver.resolve(host).await;
        });
    }

    if browser_mode {
        tokio::task::spawn_blocking(move || {
            discord::launch_browser_isolated(bound_port);
        });
    } else if !no_launch {
        tokio::task::spawn_blocking(move || {
            discord::launch_discord_clean(true, bound_port);
        });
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

    #[cfg(target_os = "macos")]
    if !no_tray {
        let srv_state = state.clone();
        let srv_handle = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio rt");
            rt.block_on(async move {
                loop {
                    tokio::select! {
                        _ = srv_state.shutdown_notify.notified() => break,
                        res = listener.accept() => {
                            if let Ok((stream, _)) = res {
                                let s = srv_state.clone();
                                tokio::spawn(async move {
                                    handle_client(stream, s).await;
                                });
                            }
                        }
                    }
                }
            });
        });
        tray::run_tray_on_current_thread(state, bound_port);
        let _ = srv_handle.join();
        return;
    }

    loop {
        tokio::select! {
            _ = state.shutdown_notify.notified() => break,
            res = listener.accept() => {
                if let Ok((stream, _)) = res {
                    let s = state.clone();
                    let sem = conn_sem.clone();
                    tokio::spawn(async move {
                        let Ok(_permit) = sem.try_acquire_owned() else { return };
                        handle_client(stream, s).await;
                    });
                }
            }
        }
    }
}

fn spawn_network_watcher(
    state: Arc<ProxyState>,
    auto_mode: bool,
    interval: Duration,
    key_fn: Option<Box<dyn Fn() -> String + Send + Sync>>,
    profile_path: Option<std::path::PathBuf>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if state.is_shutting_down() {
                break;
            }
            tokio::select! {
                _ = state.shutdown_notify.notified() => break,
                _ = tokio::time::sleep(interval) => {
                    let new_key = match &key_fn {
                        Some(f) => f(),
                        None => auto::local_network_key(),
                    };
                    if state.handle_network_change(&new_key, profile_path.as_deref()) && auto_mode && !state.rescan_in_progress.swap(true, Ordering::SeqCst) {
                        let s = state.clone();
                        let scan_key = new_key.clone();
                        tokio::spawn(async move {
                            let _guard = RescanGuard(s.clone());
                            let best = auto::discover_best_mode(&s.resolver).await;
                            if s.current_network_key() == scan_key {
                                s.set_mode(best);
                            }
                        });
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn health_and_bad_connect_integration() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = ProxyState::new(SplitMode::RecordSplit(DEFAULT_TLS_CHUNK_SIZE), None);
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
        s1.write_all(b"GET /__health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        s1.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"));
        assert!(resp.contains(r#""status":"ok""#));

        let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s2.write_all(b"CONNECT badhost:99999 HTTP/1.1\r\nHost: badhost:99999\r\n\r\n")
            .await
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).await.unwrap();
        assert!(resp2.contains("400 Bad Request"));

        state.trigger_shutdown();
    }

    #[test]
    fn non_loopback_bind_requires_auth() {
        assert!(validate_bind_config("0.0.0.0", &None).is_err());
        assert!(validate_bind_config("127.0.0.1", &None).is_ok());
        let auth = ProxyAuth::parse("u:p");
        assert!(validate_bind_config("0.0.0.0", &auth).is_ok());
    }

    #[tokio::test]
    async fn domain_learning_applies_strategy_to_real_connection() {
        let tmp = std::env::temp_dir().join("ddpi-test-domain-learning-conn.json");
        let _ = std::fs::remove_file(&tmp);
        auto::save_profile_to_path(
            &tmp,
            "net_test",
            "127.0.0.1",
            SplitMode::RecordSplit(32),
            1.0,
            25,
        );

        let state = ProxyState::new(SplitMode::None, None);
        for (h, m) in auto::load_domain_profiles_for_key(&tmp, "net_test") {
            state.set_mode_for_host(&h, m);
        }
        assert_eq!(state.mode_for_host("127.0.0.1"), SplitMode::RecordSplit(32));
        assert_eq!(state.mode_for_host("other.example"), SplitMode::None);

        // Mock upstream server that echoes received bytes back
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 512];
                if let Ok(n) = sock.read(&mut buf).await {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let srv_state = state.clone();
        tokio::spawn(async move {
            if let Ok((stream, _)) = proxy_listener.accept().await {
                handle_client(stream, srv_state).await;
            }
        });

        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        client.write_all(connect_req.as_bytes()).await.unwrap();

        let mut resp_buf = [0u8; 256];
        let n = client.read(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(resp_str.contains("200 Connection Established"));

        // Minimal TLS ClientHello record (5-byte header + 16-byte payload)
        let mut client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x10];
        client_hello.extend_from_slice(&[0x01; 16]);
        client.write_all(&client_hello).await.unwrap();

        let mut echoed = vec![0u8; client_hello.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, client_hello);

        state.trigger_shutdown();
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn network_change_invalidates_old_profiles_and_loads_new_network() {
        let tmp = std::env::temp_dir().join("ddpi-test-net-change.json");
        let _ = std::fs::remove_file(&tmp);
        auto::save_profile_to_path(&tmp, "net_old", "_default", SplitMode::SniSplit, 1.0, 20);
        auto::save_profile_to_path(
            &tmp,
            "net_old",
            "discord.com",
            SplitMode::SniSmallChunks,
            1.0,
            25,
        );
        auto::save_profile_to_path(
            &tmp,
            "net_new",
            "_default",
            SplitMode::RecordSplit(16),
            1.0,
            30,
        );

        let state = ProxyState::new(SplitMode::SniSplit, None);
        assert!(state.handle_network_change("net_old", Some(&tmp)));
        assert_eq!(
            state.mode_for_host("discord.com"),
            SplitMode::SniSmallChunks
        );

        // Same network key is a no-op
        assert!(!state.handle_network_change("net_old", Some(&tmp)));

        // Switching to net_new invalidates net_old domain profiles and loads net_new
        assert!(state.handle_network_change("net_new", Some(&tmp)));
        assert_eq!(state.current_mode(), SplitMode::RecordSplit(16));
        assert_eq!(
            state.mode_for_host("discord.com"),
            SplitMode::RecordSplit(16)
        );

        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn network_watcher_invokes_handle_network_change_on_key_change() {
        let tmp = std::env::temp_dir().join(format!(
            "ddpi-test-watcher-isolated-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let state = ProxyState::new(SplitMode::SniSplit, None);
        state.set_mode_for_host("discord.com", SplitMode::SniSmallChunks);

        let counter = Arc::new(AtomicUsize::new(0));
        let c = counter.clone();
        let handle = spawn_network_watcher(
            state.clone(),
            false,
            Duration::from_millis(10),
            Some(Box::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
                "net_changed_1".to_string()
            })),
            Some(tmp.clone()),
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while counter.load(Ordering::SeqCst) < 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        state.trigger_shutdown();
        let _ = handle.await;

        assert!(counter.load(Ordering::SeqCst) >= 1);
        // Old domain profile from previous network was invalidated on key change
        assert_eq!(
            state.mode_for_host("discord.com"),
            SplitMode::RecordSplit(DEFAULT_TLS_CHUNK_SIZE)
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn concurrent_network_changes_keep_state_consistent() {
        let tmp = std::env::temp_dir().join("ddpi-test-net-race.json");
        let _ = std::fs::remove_file(&tmp);
        auto::save_profile_to_path(&tmp, "net_1", "discord.com", SplitMode::SniSplit, 1.0, 10);
        auto::save_profile_to_path(
            &tmp,
            "net_2",
            "discord.com",
            SplitMode::RecordSplit(16),
            1.0,
            10,
        );

        let state = ProxyState::new(SplitMode::None, None);
        let s1 = state.clone();
        let s2 = state.clone();
        let p1 = tmp.clone();
        let p2 = tmp.clone();

        let t1 = std::thread::spawn(move || {
            for _ in 0..20 {
                s1.handle_network_change("net_1", Some(&p1));
            }
        });
        let t2 = std::thread::spawn(move || {
            for _ in 0..20 {
                s2.handle_network_change("net_2", Some(&p2));
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let final_key = state.current_network_key();
        let expected = if final_key == "net_1" {
            SplitMode::SniSplit
        } else {
            SplitMode::RecordSplit(16)
        };
        assert_eq!(state.mode_for_host("discord.com"), expected);
        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn stress_rescan_guard_resets_on_panic_and_abort() {
        let state = ProxyState::new(SplitMode::None, None);
        assert!(!state.rescan_in_progress.swap(true, Ordering::SeqCst));
        let s = state.clone();
        let h = tokio::spawn(async move {
            let _guard = RescanGuard(s);
            panic!("simulated probe panic");
        });
        assert!(h.await.is_err());
        assert!(!state.rescan_in_progress.load(Ordering::SeqCst));

        assert!(!state.rescan_in_progress.swap(true, Ordering::SeqCst));
        let s2 = state.clone();
        let h2 = tokio::spawn(async move {
            let _guard = RescanGuard(s2);
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        tokio::task::yield_now().await;
        h2.abort();
        let _ = h2.await;
        assert!(!state.rescan_in_progress.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn stress_watcher_exits_when_shutdown_triggered_before_poll() {
        let state = ProxyState::new(SplitMode::None, None);
        state.trigger_shutdown();
        let handle = spawn_network_watcher(state, false, Duration::from_secs(60), None, None);
        let res = tokio::time::timeout(Duration::from_millis(200), handle).await;
        assert!(
            res.is_ok(),
            "watcher should exit immediately on pre-triggered shutdown"
        );
    }

    #[test]
    fn stress_corrupted_and_missing_profile_file_safe_fallback() {
        let tmp = std::env::temp_dir().join("ddpi-test-corrupt-stress.json");
        std::fs::write(&tmp, "{not valid json!!!").unwrap();
        let state = ProxyState::new(SplitMode::SniSplit, None);
        state.set_mode_for_host("discord.com", SplitMode::SniSmallChunks);

        assert!(state.handle_network_change("net_corrupt", Some(&tmp)));
        assert_eq!(
            state.current_mode(),
            SplitMode::RecordSplit(DEFAULT_TLS_CHUNK_SIZE)
        );
        assert_eq!(
            state.mode_for_host("discord.com"),
            SplitMode::RecordSplit(DEFAULT_TLS_CHUNK_SIZE)
        );

        let missing = std::env::temp_dir().join("ddpi-test-nonexistent-99999.json");
        let _ = std::fs::remove_file(&missing);
        assert!(state.handle_network_change("net_missing", Some(&missing)));
        assert_eq!(
            state.current_mode(),
            SplitMode::RecordSplit(DEFAULT_TLS_CHUNK_SIZE)
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn stress_concurrent_http_connect_and_abrupt_drops() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let up_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = sock.read(&mut buf).await {
                        let _ = sock.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let state = ProxyState::new(SplitMode::RecordSplit(32), None);
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let srv_state = state.clone();
        let srv_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = srv_state.shutdown_notify.notified() => break,
                    res = proxy.accept() => {
                        if let Ok((stream, _)) = res {
                            let s = srv_state.clone();
                            tokio::spawn(async move { handle_client(stream, s).await; });
                        }
                    }
                }
            }
        });

        let mut clients = Vec::new();
        for i in 0..24usize {
            clients.push(tokio::spawn(async move {
                let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
                if i % 4 == 0 {
                    // Abrupt drop mid-request
                    let _ = c.write_all(b"CONNECT 127.0.0.1:").await;
                    drop(c);
                    return;
                }
                let req = format!(
                    "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
                );
                c.write_all(req.as_bytes()).await.unwrap();
                let mut resp = [0u8; 128];
                let n = c.read(&mut resp).await.unwrap();
                assert!(String::from_utf8_lossy(&resp[..n]).contains("200 Connection Established"));
                let payload = b"\x16\x03\x01\x00\x05hello";
                c.write_all(payload).await.unwrap();
                let mut echoed = [0u8; 10];
                c.read_exact(&mut echoed).await.unwrap();
                assert_eq!(&echoed, payload);
            }));
        }

        for h in clients {
            h.await.unwrap();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while state.active_sockets.load(Ordering::Relaxed) > 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(state.active_sockets.load(Ordering::Relaxed), 0);

        state.trigger_shutdown();
        let _ = srv_task.await;
        up_task.abort();
    }

    #[tokio::test]
    async fn p0_tcp_ok_but_eof_after_client_hello_records_failure() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let up_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = sock.read(&mut buf).await;
                    // Simulate DPI closing/resetting immediately after ClientHello
                    drop(sock);
                });
            }
        });

        let state = ProxyState::new(SplitMode::None, None);
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let srv_state = state.clone();
        let srv_task = tokio::spawn(async move {
            if let Ok((stream, _)) = proxy.accept().await {
                handle_client(stream, srv_state).await;
            }
        });

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 128];
        let n = c.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("200 Connection Established"));

        let hello = [0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
        c.write_all(&hello).await.unwrap();
        let _ = srv_task.await;

        assert_eq!(state.consecutive_failures.load(Ordering::Relaxed), 1);
        up_task.abort();
    }

    #[tokio::test]
    async fn p0_real_tls_and_alert_responses_record_success_not_dpi_failure() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let up_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if sock.read(&mut buf).await.is_ok() {
                        // TLS Alert record (0x15): server responded with TLS, not DPI drop
                        let _ = sock
                            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                            .await;
                    }
                });
            }
        });

        let state = ProxyState::new(SplitMode::None, None);
        state.consecutive_failures.store(3, Ordering::Relaxed);
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let srv_state = state.clone();
        let srv_task = tokio::spawn(async move {
            if let Ok((stream, _)) = proxy.accept().await {
                handle_client(stream, srv_state).await;
            }
        });

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 128];
        let _ = c.read(&mut resp).await.unwrap();
        let hello = [0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
        c.write_all(&hello).await.unwrap();

        let mut alert = [0u8; 7];
        c.read_exact(&mut alert).await.unwrap();
        assert_eq!(alert[0], 0x15);
        drop(c);
        let _ = srv_task.await;

        // TLS Alert is neither DPI failure (3 -> 4) nor handshake success (3 -> 0)
        assert_eq!(state.consecutive_failures.load(Ordering::Relaxed), 3);
        up_task.abort();
    }

    #[tokio::test]
    async fn p0_server_hello_records_success_and_preserves_first_bytes() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let server_hello = [0x16u8, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00];
        let up_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if sock.read(&mut buf).await.is_ok() {
                        let _ = sock.write_all(&server_hello).await;
                    }
                });
            }
        });

        let state = ProxyState::new(SplitMode::None, None);
        state.consecutive_failures.store(3, Ordering::Relaxed);
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let srv_state = state.clone();
        let srv_task = tokio::spawn(async move {
            if let Ok((stream, _)) = proxy.accept().await {
                handle_client(stream, srv_state).await;
            }
        });

        let mut c = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 128];
        let _ = c.read(&mut resp).await.unwrap();
        let hello = [0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5];
        c.write_all(&hello).await.unwrap();

        let mut got = [0u8; 9];
        c.read_exact(&mut got).await.unwrap();
        assert_eq!(got, server_hello);
        drop(c);
        let _ = srv_task.await;

        assert_eq!(state.consecutive_failures.load(Ordering::Relaxed), 0);
        up_task.abort();
    }

    #[test]
    fn p1_domain_profile_update_does_not_affect_other_domains() {
        let state = ProxyState::new(SplitMode::RecordSplit(32), None);
        state.set_mode_for_host("discord.com", SplitMode::SniSplit);
        state.set_mode_for_host("gateway.discord.gg", SplitMode::RecordSplit(16));

        // Updating failed domain profile leaves other domains intact
        state.set_mode_for_host("discord.com", SplitMode::SniSmallChunks);
        assert_eq!(
            state.mode_for_host("discord.com"),
            SplitMode::SniSmallChunks
        );
        assert_eq!(
            state.mode_for_host("gateway.discord.gg"),
            SplitMode::RecordSplit(16)
        );
    }
}
