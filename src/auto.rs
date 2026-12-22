use std::collections::HashMap;
use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;

use crate::doh::DohResolver;
use crate::logger;
use crate::tls_split::{transform_hello, SplitMode};
use crate::updater::sha256_hex;

const PROBE_HOSTS: &[&str] = &["discord.com", "gateway.discord.gg", "cdn.discordapp.com"];
const SCAN_TIMEOUT: Duration = Duration::from_secs(15);
const PROFILE_TTL_SECS: u64 = 7 * 24 * 3600;
const MAX_DOMAINS_PER_NET: usize = 64;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn config_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    return std::env::var("APPDATA")
        .ok()
        .map(|a| PathBuf::from(a).join("ddpi").join("config.json"));
    #[cfg(not(target_os = "windows"))]
    return std::env::var("HOME").ok().map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("ddpi")
            .join("config.json")
    });
}

pub fn local_network_key() -> String {
    let gw = detect_local_gateway().unwrap_or_else(|| "no-gw".to_string());
    let local_ip = detect_local_ip().unwrap_or_else(|| "no-ip".to_string());
    let gw_mac = detect_gateway_mac(&gw).unwrap_or_else(|| "no-mac".to_string());
    let combined = format!("{gw}|{gw_mac}|{local_ip}");
    let hash = sha256_hex(combined.as_bytes());
    format!("net_{}", &hash[..12])
}

fn detect_local_ip() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    Some(sock.local_addr().ok()?.ip().to_string())
}

fn detect_gateway_mac(gw_ip: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let out = crate::process::hidden_command("arp", "gateway_mac")
            .args(["-a", gw_ip])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains(gw_ip) {
                for tok in line.split_whitespace() {
                    if tok.len() == 17 && (tok.contains('-') || tok.contains(':')) {
                        return Some(tok.to_ascii_lowercase());
                    }
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        let out = crate::process::hidden_command("arp", "gateway_mac")
            .args(["-n", gw_ip])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if line.contains(gw_ip) {
                for tok in line.split_whitespace() {
                    if tok.len() == 17 && tok.contains(':') {
                        return Some(tok.to_ascii_lowercase());
                    }
                }
            }
        }
        None
    }
}

fn detect_local_gateway() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let out = crate::process::hidden_command("route", "local_gateway")
            .args(["PRINT", "0.0.0.0"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
                return Some(parts[2].to_string());
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let out = crate::process::hidden_command("ip", "local_gateway")
            .args(["route", "show", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        text.split_whitespace()
            .skip_while(|&w| w != "via")
            .nth(1)
            .map(|s| s.to_string())
    }
    #[cfg(target_os = "macos")]
    {
        let out = crate::process::hidden_command("route", "local_gateway")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("gateway:") {
                return Some(rest.trim().to_string());
            }
        }
        None
    }
}

pub fn load_cached_mode_for_key(path: &std::path::Path, net_key: &str) -> Option<SplitMode> {
    let raw = fs::read_to_string(path).ok()?;
    let json: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let net_entry = json.get("networks").and_then(|n| n.get(net_key))?;
    // Schema v1 compatibility: string directly under networks[net_key]
    if let Some(mode_str) = net_entry.as_str() {
        return Some(SplitMode::from_str_name(mode_str, 32));
    }
    // Schema v2: networks[net_key]["_default"]["mode"]
    let def = net_entry.get("_default")?;
    let updated = def.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0);
    if updated > 0 && now_unix_secs().saturating_sub(updated) > PROFILE_TTL_SECS {
        return None;
    }
    let mode_str = def.get("mode")?.as_str()?;
    Some(SplitMode::from_str_name(mode_str, 32))
}

pub fn load_domain_profiles_for_key(
    path: &std::path::Path,
    net_key: &str,
) -> HashMap<String, SplitMode> {
    let mut out = HashMap::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return out;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return out;
    };
    let Some(net_obj) = json
        .get("networks")
        .and_then(|n| n.get(net_key))
        .and_then(|v| v.as_object())
    else {
        return out;
    };
    let now = now_unix_secs();
    for (host, val) in net_obj {
        if host == "_default" {
            continue;
        }
        let updated = val.get("updated_at").and_then(|v| v.as_u64()).unwrap_or(0);
        if updated > 0 && now.saturating_sub(updated) > PROFILE_TTL_SECS {
            continue;
        }
        if let Some(mode_str) = val.get("mode").and_then(|v| v.as_str()) {
            out.insert(
                host.to_ascii_lowercase(),
                SplitMode::from_str_name(mode_str, 32),
            );
        }
    }
    out
}

pub fn load_cached_mode() -> Option<SplitMode> {
    let path = config_path()?;
    let net_key = local_network_key();
    load_cached_mode_for_key(&path, &net_key)
}

pub fn load_domain_profiles() -> HashMap<String, SplitMode> {
    let Some(path) = config_path() else {
        return HashMap::new();
    };
    let net_key = local_network_key();
    load_domain_profiles_for_key(&path, &net_key)
}

pub fn save_profile_to_path(
    path: &std::path::Path,
    net_key: &str,
    host_key: &str,
    mode: SplitMode,
    success_rate: f64,
    median_latency_ms: u64,
) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut json = fs::read_to_string(path)
        .ok()
        .and_then(|r| serde_json::from_str::<serde_json::Value>(&r).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    if let Some(obj) = json.as_object_mut() {
        obj.insert("schema_version".into(), serde_json::json!(2));
        let nets = obj
            .entry("networks")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(nobj) = nets.as_object_mut() {
            // Migrate v1 string entry if present
            if nobj.get(net_key).is_some_and(|v| v.is_string()) {
                nobj.insert(net_key.to_string(), serde_json::json!({}));
            }
            let net_map = nobj
                .entry(net_key.to_string())
                .or_insert_with(|| serde_json::json!({}));
            if let Some(dobj) = net_map.as_object_mut() {
                if dobj.len() >= MAX_DOMAINS_PER_NET && !dobj.contains_key(host_key) {
                    if let Some(first_k) = dobj.keys().find(|k| *k != "_default").cloned() {
                        dobj.remove(&first_k);
                    }
                }
                dobj.insert(
                    host_key.to_ascii_lowercase(),
                    serde_json::json!({
                        "mode": mode.as_str(),
                        "success_rate": success_rate,
                        "median_latency_ms": median_latency_ms,
                        "updated_at": now_unix_secs(),
                    }),
                );
            }
        }
    }
    let tmp = path.with_extension("tmp");
    if let Ok(s) = serde_json::to_string_pretty(&json) {
        if fs::write(&tmp, &s).is_ok() && fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
            let _ = fs::write(path, &s);
        }
    }
}

pub fn save_cached_mode(mode: SplitMode) {
    let Some(path) = config_path() else { return };
    let net_key = local_network_key();
    save_profile_to_path(&path, &net_key, "_default", mode, 1.0, 0);
}

fn build_tls_connector() -> TlsConnector {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

async fn probe_tls_handshake(
    connector: &TlsConnector,
    host: &str,
    ip: std::net::IpAddr,
    mode: SplitMode,
) -> Option<Duration> {
    let t0 = Instant::now();
    let addr = SocketAddr::new(ip, 443);
    let tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = tcp.set_nodelay(true);
    let (mut tcp_r, mut tcp_w) = tcp.into_split();
    let (bridge_tls, bridge_net) = tokio::io::duplex(32 * 1024);
    let (mut net_r, mut net_w) = tokio::io::split(bridge_net);

    let got_server_tls = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let got_server_tls_in = got_server_tls.clone();

    let pump_out = tokio::spawn(async move {
        let mut hello_buf = BytesMut::with_capacity(4096);
        let mut sent_first = false;
        let mut buf = [0u8; 8192];
        while let Ok(n) = net_r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if !sent_first {
                hello_buf.extend_from_slice(&buf[..n]);
                if hello_buf.len() >= 5 && hello_buf[0] == 0x16 && hello_buf[1] == 0x03 {
                    let rec_len = u16::from_be_bytes([hello_buf[3], hello_buf[4]]) as usize;
                    if hello_buf.len() < 5 + rec_len {
                        continue;
                    }
                    sent_first = true;
                    let transformed = transform_hello(&hello_buf, mode);
                    if matches!(mode, SplitMode::TcpFrag(_) | SplitMode::TlsAndTcpCombo)
                        && transformed.len() > 2
                    {
                        let split_at = match mode {
                            SplitMode::TcpFrag(b) => b.min(transformed.len()),
                            _ => 2.min(transformed.len()),
                        };
                        if tcp_w.write_all(&transformed[..split_at]).await.is_err() {
                            break;
                        }
                        let _ = tcp_w.flush().await;
                        if tcp_w.write_all(&transformed[split_at..]).await.is_err() {
                            break;
                        }
                    } else if tcp_w.write_all(&transformed).await.is_err() {
                        break;
                    }
                } else if hello_buf.len() >= 5 {
                    sent_first = true;
                    if tcp_w.write_all(&hello_buf).await.is_err() {
                        break;
                    }
                }
            } else if tcp_w.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    });

    let pump_in = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        while let Ok(n) = tcp_r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if n >= 3 && buf[0] == 0x16 && buf[1] == 0x03 {
                got_server_tls_in.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if net_w.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    });

    let server_name = ServerName::try_from(host.to_string()).ok()?;
    let res = tokio::time::timeout(
        Duration::from_secs(4),
        connector.connect(server_name, bridge_tls),
    )
    .await;
    pump_out.abort();
    pump_in.abort();

    if matches!(res, Ok(Ok(_))) && got_server_tls.load(std::sync::atomic::Ordering::Relaxed) {
        Some(t0.elapsed())
    } else {
        None
    }
}

pub async fn verify_direct_tls(resolver: &DohResolver) -> bool {
    let connector = build_tls_connector();
    for &host in PROBE_HOSTS {
        let Ok(ips) = resolver.resolve(host).await else {
            return false;
        };
        let Some(&ip) = ips.first() else {
            return false;
        };
        if probe_tls_handshake(&connector, host, ip, SplitMode::None)
            .await
            .is_none()
        {
            return false;
        }
    }
    true
}

fn notify_user(title: &str, msg: &str) {
    println!("[{title}] {msg}");
    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        extern "system" {
            fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
        }
        let t: Vec<u16> = OsStr::new(msg)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let c: Vec<u16> = OsStr::new(title)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MessageBoxW(0, t.as_ptr(), c.as_ptr(), 0x00000030);
        }
    }
}

pub fn should_persist_scan_result(started_key: &str, current_key: &str) -> bool {
    started_key == current_key
}

pub async fn discover_best_mode(resolver: &DohResolver) -> SplitMode {
    let scan_net_key = local_network_key();
    let connector = build_tls_connector();

    let mut host_ips = Vec::new();
    for &host in PROBE_HOSTS {
        if let Ok(ips) = resolver.resolve(host).await {
            if let Some(&ip) = ips.first() {
                host_ips.push((host, ip));
            }
        }
    }
    if host_ips.is_empty() {
        logger::log_error(
            "auto",
            "Could not resolve any Discord hosts during --auto scan",
        );
        return SplitMode::RecordSplit(32);
    }

    let mut direct_ok = 0usize;
    for &(host, ip) in &host_ips {
        if probe_tls_handshake(&connector, host, ip, SplitMode::None)
            .await
            .is_some()
        {
            direct_ok += 1;
        }
    }
    if direct_ok == host_ips.len() {
        println!("No DPI block detected on this network (direct TLS succeeded).");
        if should_persist_scan_result(&scan_net_key, &local_network_key()) {
            save_cached_mode(SplitMode::None);
        }
        return SplitMode::None;
    }

    let candidates = [
        SplitMode::RecordSplit(32),
        SplitMode::RecordSplit(16),
        SplitMode::SniSplit,
        SplitMode::SniSmallChunks,
        SplitMode::RandomSplit,
        SplitMode::TlsAndTcpCombo,
        SplitMode::TcpFrag(1),
        SplitMode::TcpFrag(2),
    ];

    let mut set = JoinSet::new();
    for mode in candidates {
        let conn = connector.clone();
        let targets = host_ips.clone();
        set.spawn(async move {
            let mut latencies = Vec::new();
            for _ in 0..2 {
                for &(host, ip) in &targets {
                    if let Some(d) = probe_tls_handshake(&conn, host, ip, mode).await {
                        latencies.push(d);
                    }
                }
            }
            (mode, latencies)
        });
    }

    let mut best: Option<(SplitMode, usize, Duration)> = None;
    let scan_res = tokio::time::timeout(SCAN_TIMEOUT, async {
        while let Some(res) = set.join_next().await {
            if let Ok((mode, mut latencies)) = res {
                if latencies.is_empty() {
                    continue;
                }
                latencies.sort();
                let median = latencies[latencies.len() / 2];
                let successes = latencies.len();
                let better = match best {
                    None => true,
                    Some((_, best_ok, best_med)) => {
                        successes > best_ok || (successes == best_ok && median < best_med)
                    }
                };
                if better {
                    best = Some((mode, successes, median));
                }
            }
        }
    })
    .await;
    if scan_res.is_err() {
        set.shutdown().await;
        logger::log_error(
            "auto",
            "Auto scan timed out (INCONCLUSIVE); all probe tasks shut down",
        );
        return load_cached_mode().unwrap_or(SplitMode::RecordSplit(32));
    }

    match best {
        Some((chosen, _, _)) => {
            if should_persist_scan_result(&scan_net_key, &local_network_key()) {
                save_cached_mode(chosen);
            }
            println!("Auto-scan selected mode: {}", chosen.as_str());
            chosen
        }
        None => {
            let msg = "All DPI bypass strategies failed during --auto scan on this network.";
            logger::log_error("auto", msg);
            notify_user("ddpi", msg);
            SplitMode::RecordSplit(32)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_key_is_hashed_and_fixed_length() {
        let key = local_network_key();
        assert!(key.starts_with("net_"));
        assert_eq!(key.len(), 16);
    }

    #[test]
    fn schema_v2_and_v1_migration_work() {
        let tmp = std::env::temp_dir().join("ddpi-test-v2-cache.json");
        let _ = fs::remove_file(&tmp);
        fs::write(&tmp, r#"{"networks":{"net_000000000000":"sni-split"}}"#).unwrap();
        assert_eq!(
            load_cached_mode_for_key(&tmp, "net_000000000000"),
            Some(SplitMode::SniSplit)
        );
        save_profile_to_path(
            &tmp,
            "net_000000000000",
            "discord.com",
            SplitMode::RecordSplit(16),
            1.0,
            42,
        );
        let map = load_domain_profiles_for_key(&tmp, "net_000000000000");
        assert_eq!(map.get("discord.com"), Some(&SplitMode::RecordSplit(16)));
        assert_eq!(load_cached_mode_for_key(&tmp, "net_111111111111"), None);
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn domain_profiles_and_network_isolation() {
        let tmp = std::env::temp_dir().join("ddpi-test-domain-iso.json");
        let _ = fs::remove_file(&tmp);
        save_profile_to_path(
            &tmp,
            "net_aaaa",
            "discord.com",
            SplitMode::SniSplit,
            1.0,
            50,
        );
        save_profile_to_path(
            &tmp,
            "net_aaaa",
            "gateway.discord.gg",
            SplitMode::RecordSplit(32),
            1.0,
            60,
        );
        let map_a = load_domain_profiles_for_key(&tmp, "net_aaaa");
        assert_eq!(map_a.get("discord.com"), Some(&SplitMode::SniSplit));
        assert_eq!(
            map_a.get("gateway.discord.gg"),
            Some(&SplitMode::RecordSplit(32))
        );
        assert!(load_domain_profiles_for_key(&tmp, "net_bbbb").is_empty());

        fs::write(&tmp, "{corrupt json").unwrap();
        assert_eq!(load_cached_mode_for_key(&tmp, "net_aaaa"), None);
        assert!(load_domain_profiles_for_key(&tmp, "net_aaaa").is_empty());
        let _ = fs::remove_file(&tmp);
    }

    #[tokio::test]
    async fn auto_scan_joinset_timeout_cancels_pending_probes() {
        let mut set = JoinSet::new();
        set.spawn(async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            (SplitMode::SniSplit, vec![Duration::from_millis(5)])
        });
        set.spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            (SplitMode::RecordSplit(32), vec![Duration::from_secs(30)])
        });

        let mut results = Vec::new();
        let res = tokio::time::timeout(Duration::from_millis(50), async {
            while let Some(joined) = set.join_next().await {
                if let Ok(item) = joined {
                    results.push(item);
                }
            }
        })
        .await;

        assert!(res.is_err(), "expected timeout while slow probe is pending");
        set.shutdown().await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, SplitMode::SniSplit);
    }

    #[test]
    fn scan_result_not_persisted_when_network_changes_mid_scan() {
        assert!(should_persist_scan_result("net_aaaa", "net_aaaa"));
        assert!(!should_persist_scan_result("net_aaaa", "net_bbbb"));
    }
}
