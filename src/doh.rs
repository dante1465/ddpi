use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex};
use tokio_rustls::TlsConnector;

const DOH_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_DOH_BODY_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct DohProvider {
    pub ip: IpAddr,
    pub sni: String,
    pub path_prefix: String,
}

impl DohProvider {
    pub fn cloudflare() -> Self {
        Self {
            ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            sni: "1.1.1.1".to_string(),
            path_prefix: "/dns-query".to_string(),
        }
    }

    pub fn google() -> Self {
        Self {
            ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            sni: "8.8.8.8".to_string(),
            path_prefix: "/resolve".to_string(),
        }
    }
}

struct CacheEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
}

type CoalesceRx = watch::Receiver<Option<Result<Vec<IpAddr>, String>>>;

pub struct DohResolver {
    max_entries: usize,
    cache: Mutex<(HashMap<String, CacheEntry>, VecDeque<String>)>,
    inflight: Mutex<HashMap<String, CoalesceRx>>,
    tls_connector: TlsConnector,
    providers: Vec<DohProvider>,
    hits: AtomicU64,
    misses: AtomicU64,
}

pub fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

impl DohResolver {
    pub fn new(max_entries: usize) -> Self {
        Self::with_providers(
            max_entries,
            vec![DohProvider::cloudflare(), DohProvider::google()],
        )
    }

    pub fn with_providers(max_entries: usize, providers: Vec<DohProvider>) -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Self {
            max_entries,
            cache: Mutex::new((HashMap::new(), VecDeque::new())),
            inflight: Mutex::new(HashMap::new()),
            tls_connector: TlsConnector::from(Arc::new(config)),
            providers,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub async fn stats(&self) -> (usize, u64, u64) {
        let guard = self.cache.lock().await;
        (
            guard.0.len(),
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    pub async fn cache_set(&self, host: &str, ips: Vec<IpAddr>, ttl_secs: u64) {
        if ttl_secs == 0 {
            return;
        }
        let now = Instant::now();
        let mut guard = self.cache.lock().await;
        let (map, order) = &mut *guard;

        if map.contains_key(host) {
            order.retain(|k| k != host);
        } else if map.len() >= self.max_entries {
            let expired: Vec<String> = map
                .iter()
                .filter(|(_, v)| v.expires <= now)
                .map(|(k, _)| k.clone())
                .collect();
            for k in expired {
                map.remove(&k);
                order.retain(|x| x != &k);
            }
            while map.len() >= self.max_entries {
                if let Some(oldest) = order.pop_front() {
                    map.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        order.push_back(host.to_string());
        map.insert(
            host.to_string(),
            CacheEntry {
                ips,
                expires: now + Duration::from_secs(ttl_secs),
            },
        );
    }

    pub async fn promote_ip(&self, host: &str, good_ip: IpAddr) {
        let mut guard = self.cache.lock().await;
        if let Some(entry) = guard.0.get_mut(host) {
            if entry.ips.len() > 1 && entry.ips[0] != good_ip {
                if let Some(idx) = entry.ips.iter().position(|&ip| ip == good_ip) {
                    entry.ips.remove(idx);
                    entry.ips.insert(0, good_ip);
                }
            }
        }
    }

    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if !is_valid_hostname(host) {
            return Err("Invalid hostname".into());
        }

        {
            let mut guard = self.cache.lock().await;
            if let Some(entry) = guard.0.get(host) {
                if entry.expires > Instant::now() {
                    let ips = entry.ips.clone();
                    guard.1.retain(|k| k != host);
                    guard.1.push_back(host.to_string());
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    return Ok(ips);
                }
            }
        }

        let tx_opt = {
            let mut inflight = self.inflight.lock().await;
            if let Some(existing_rx) = inflight.get(host) {
                let mut rx = existing_rx.clone();
                drop(inflight);
                if let Some(res) = rx.borrow().as_ref() {
                    return res.clone();
                }
                if rx.changed().await.is_ok() {
                    if let Some(res) = rx.borrow().as_ref() {
                        return res.clone();
                    }
                }
                return Err("Coalesced DoH lookup failed".into());
            }
            let (tx, rx) = watch::channel(None);
            inflight.insert(host.to_string(), rx);
            tx
        };

        self.misses.fetch_add(1, Ordering::Relaxed);
        let result = self.resolve_uncached(host).await;

        {
            let mut inflight = self.inflight.lock().await;
            inflight.remove(host);
        }
        let _ = tx_opt.send(Some(result.clone()));
        result
    }

    async fn resolve_uncached(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let mut backoff_ms = 25u64;
        for attempt in 0..2 {
            for prov in &self.providers {
                let a_path = format!("{}?name={host}&type=A", prov.path_prefix);
                let aaaa_path = format!("{}?name={host}&type=AAAA", prov.path_prefix);
                let (res_a, res_aaaa) = tokio::join!(
                    self.query_doh(prov, &a_path),
                    self.query_doh(prov, &aaaa_path)
                );

                let mut combined = Vec::new();
                let mut min_ttl = 300u64;
                if let Ok((ips_a, ttl_a)) = res_a {
                    combined.extend(ips_a);
                    min_ttl = min_ttl.min(ttl_a);
                }
                if let Ok((ips_aaaa, ttl_aaaa)) = res_aaaa {
                    combined.extend(ips_aaaa);
                    min_ttl = min_ttl.min(ttl_aaaa);
                }
                if !combined.is_empty() {
                    self.cache_set(host, combined.clone(), min_ttl).await;
                    return Ok(combined);
                }
            }
            if attempt == 0 {
                let jitter = (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos() as u64)
                    .unwrap_or(0))
                    % 20;
                tokio::time::sleep(Duration::from_millis(backoff_ms + jitter)).await;
                backoff_ms *= 2;
            }
        }

        match tokio::net::lookup_host((host, 443)).await {
            Ok(addrs) => {
                let mut ips = Vec::new();
                for a in addrs {
                    if !ips.contains(&a.ip()) {
                        ips.push(a.ip());
                    }
                }
                if ips.is_empty() {
                    return Err("System DNS returned no addresses".into());
                }
                self.cache_set(host, ips.clone(), 60).await;
                Ok(ips)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn query_doh(
        &self,
        prov: &DohProvider,
        path: &str,
    ) -> Result<(Vec<IpAddr>, u64), String> {
        let fut = async {
            let tcp = TcpStream::connect((prov.ip, 443))
                .await
                .map_err(|e| e.to_string())?;
            let _ = tcp.set_nodelay(true);
            let server_name = ServerName::try_from(prov.sni.clone()).map_err(|e| e.to_string())?;
            let mut tls = self
                .tls_connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| e.to_string())?;

            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n",
                prov.sni
            );
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| e.to_string())?;

            let mut buf = BytesMut::with_capacity(2048);
            while buf.len() < MAX_DOH_BODY_BYTES {
                match tls.read_buf(&mut buf).await {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            parse_doh_http_response(&buf)
        };

        tokio::time::timeout(DOH_TIMEOUT, fut)
            .await
            .map_err(|_| "DoH timeout".to_string())?
    }
}

pub fn parse_doh_http_response(raw: &[u8]) -> Result<(Vec<IpAddr>, u64), String> {
    let text = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
    let (headers, body) = text.split_once("\r\n\r\n").ok_or("Invalid HTTP response")?;
    let status_line = headers.lines().next().unwrap_or("");
    if !status_line.contains("200") {
        return Err(format!("DoH HTTP error: {status_line}"));
    }

    let is_chunked = headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let decoded_body;
    let json_str = if is_chunked {
        decoded_body = decode_chunked_body(body)?;
        decoded_body.as_str()
    } else {
        body
    };

    let json: serde_json::Value = serde_json::from_str(json_str).map_err(|e| e.to_string())?;
    let answers = json
        .get("Answer")
        .and_then(|v| v.as_array())
        .ok_or("No Answer")?;

    let mut ips = Vec::new();
    let mut min_ttl = 300u64;
    for a in answers {
        let rtype = a.get("type").and_then(|v| v.as_u64());
        if rtype == Some(1) || rtype == Some(28) {
            if let Some(data) = a.get("data").and_then(|v| v.as_str()) {
                if let Ok(ip_addr) = data.parse::<IpAddr>() {
                    if !ips.contains(&ip_addr) {
                        ips.push(ip_addr);
                    }
                    if let Some(ttl) = a.get("TTL").and_then(|v| v.as_u64()) {
                        min_ttl = min_ttl.min(ttl);
                    }
                }
            }
        }
    }
    if ips.is_empty() {
        return Err("No A/AAAA records".into());
    }
    Ok((ips, min_ttl.min(3600)))
}

fn decode_chunked_body(body: &str) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, after) = rest.split_once("\r\n").ok_or("Invalid chunked body")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| "Invalid chunk size")?;
        if size == 0 {
            break;
        }
        if after.len() < size + 2 {
            return Err("Truncated chunk".into());
        }
        out.push_str(&after[..size]);
        rest = &after[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[tokio::test]
    async fn lru_eviction_respects_max_entries() {
        let resolver = DohResolver::new(2);
        resolver
            .cache_set("a.example", vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))], 60)
            .await;
        resolver
            .cache_set("b.example", vec![IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2))], 60)
            .await;
        resolver
            .cache_set("c.example", vec![IpAddr::V4(Ipv4Addr::new(3, 3, 3, 3))], 60)
            .await;
        let (size, _, _) = resolver.stats().await;
        assert_eq!(size, 2);
    }

    #[test]
    fn parses_a_and_aaaa_chunked_doh_response() {
        let json = r#"{"Answer":[{"type":1,"TTL":120,"data":"162.159.135.232"},{"type":28,"TTL":90,"data":"2606:4700::1"}]}"#;
        let raw = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            json.len(),
            json
        );
        let (ips, ttl) = parse_doh_http_response(raw.as_bytes()).unwrap();
        assert_eq!(ttl, 90);
        assert!(ips.contains(&IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232))));
        assert!(ips.contains(&IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1))));
    }

    #[tokio::test]
    async fn concurrent_resolve_coalesces_without_deadlock() {
        let resolver = Arc::new(DohResolver::new(16));
        resolver
            .cache_set(
                "cached.example",
                vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))],
                60,
            )
            .await;
        let mut handles = Vec::new();
        for _ in 0..16 {
            let r = resolver.clone();
            handles.push(tokio::spawn(
                async move { r.resolve("cached.example").await },
            ));
        }
        for h in handles {
            let res = h.await.unwrap().unwrap();
            assert_eq!(res, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
        }
    }
}
