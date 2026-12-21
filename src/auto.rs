use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use crate::doh::DohResolver;
use crate::tls_split::{send_with_mode, SplitMode};

fn config_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    return std::env::var("APPDATA")
        .ok()
        .map(|a| PathBuf::from(a).join("ddpi").join("config.json"));
    #[cfg(not(target_os = "windows"))]
    return std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".config").join("ddpi").join("config.json"));
}

pub fn load_cached_mode() -> Option<SplitMode> {
    let path = config_path()?;
    let raw = fs::read_to_string(path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let mode_str = json.get("mode")?.as_str()?;
    Some(SplitMode::from_str_name(mode_str, 32))
}

pub fn save_cached_mode(mode: SplitMode) {
    let Some(path) = config_path() else { return };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = serde_json::json!({ "mode": mode.as_str() }).to_string();
    let _ = fs::write(path, body);
}

pub async fn discover_best_mode(resolver: &DohResolver) -> SplitMode {
    let candidates = [
        SplitMode::RecordSplit(32),
        SplitMode::RecordSplit(16),
        SplitMode::SniSplit,
        SplitMode::TcpFrag(2),
    ];

    let Ok(ips) = resolver.resolve("discord.com").await else {
        return SplitMode::RecordSplit(32);
    };
    let Some(&ip) = ips.first() else {
        return SplitMode::RecordSplit(32);
    };

    // Minimal valid-length TLS 1.2 ClientHello probe for discord.com
    let probe_hello = build_probe_client_hello("discord.com");
    let mut best: Option<(SplitMode, Duration)> = None;

    for mode in candidates {
        let t0 = Instant::now();
        let addr = SocketAddr::new(ip, 443);
        if let Ok(Ok(mut stream)) = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await {
            let _ = stream.set_nodelay(true);
            if send_with_mode(&mut stream, &probe_hello, mode).await.is_ok() {
                let mut resp = [0u8; 5];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut resp)).await {
                    if n >= 3 && resp[0] == 0x16 && resp[1] == 0x03 {
                        let elapsed = t0.elapsed();
                        if best.is_none_or(|(_, b)| elapsed < b) {
                            best = Some((mode, elapsed));
                        }
                    }
                }
            }
        }
    }

    let chosen = best.map(|(m, _)| m).unwrap_or(SplitMode::RecordSplit(32));
    save_cached_mode(chosen);
    chosen
}

fn build_probe_client_hello(host: &str) -> Vec<u8> {
    let host_bytes = host.as_bytes();
    let sni_ext_len = 5 + host_bytes.len();
    let exts_len = 4 + sni_ext_len;
    let body_len = 2 + 32 + 1 + 4 + 2 + 2 + exts_len;
    let hs_len = 4 + body_len;

    let mut buf = Vec::with_capacity(5 + hs_len);
    buf.extend_from_slice(&[0x16, 0x03, 0x01]);
    buf.extend_from_slice(&(hs_len as u16).to_be_bytes());
    buf.push(0x01); // ClientHello
    buf.push(0x00);
    buf.extend_from_slice(&(body_len as u16).to_be_bytes());
    buf.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    buf.extend_from_slice(&[0x42; 32]); // Random
    buf.push(0x00); // Session ID len
    buf.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    buf.extend_from_slice(&[0x01, 0x00]); // Compression: null
    buf.extend_from_slice(&(exts_len as u16).to_be_bytes());
    buf.extend_from_slice(&[0x00, 0x00]); // SNI extension
    buf.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    buf.extend_from_slice(&((sni_ext_len - 2) as u16).to_be_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(host_bytes);
    buf
}
