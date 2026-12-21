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
use tokio::sync::{Mutex, Notify};
use tokio_rustls::TlsConnector;

const DOH_TIMEOUT: Duration = Duration::from_secs(3);

struct CacheEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
}

pub struct DohResolver {
    max_entries: usize,
    cache: Mutex<(HashMap<String, CacheEntry>, VecDeque<String>)>,
    inflight: Mutex<HashMap<String, Arc<Notify>>>,
    tls_connector: TlsConnector,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl DohResolver {
    pub fn new(max_entries: usize) -> Self {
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

        let notify = {
            let mut inflight = self.inflight.lock().await;
            if let Some(existing) = inflight.get(host) {
                let n = existing.clone();
                drop(inflight);
                n.notified().await;
                let guard = self.cache.lock().await;
                if let Some(entry) = guard.0.get(host) {
                    if entry.expires > Instant::now() {
                        return Ok(entry.ips.clone());
                    }
                }
                return Err("Coalesced DoH lookup failed".into());
            }
            let n = Arc::new(Notify::new());
            inflight.insert(host.to_string(), n.clone());
            n
        };

        self.misses.fetch_add(1, Ordering::Relaxed);
        let result = self.resolve_uncached(host).await;

        {
            let mut inflight = self.inflight.lock().await;
            inflight.remove(host);
        }
        notify.notify_waiters();
        result
    }

    async fn resolve_uncached(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let mut backoff_ms = 25u64;
        for attempt in 0..2 {
            if let Ok((ips, ttl)) = self
                .query_doh(
                    Ipv4Addr::new(1, 1, 1, 1),
                    "1.1.1.1",
                    &format!("/dns-query?name={host}&type=A"),
                )
                .await
            {
                self.cache_set(host, ips.clone(), ttl).await;
                return Ok(ips);
            }
            if let Ok((ips, ttl)) = self
                .query_doh(
                    Ipv4Addr::new(8, 8, 8, 8),
                    "8.8.8.8",
                    &format!("/resolve?name={host}&type=A"),
                )
                .await
            {
                self.cache_set(host, ips.clone(), ttl).await;
                return Ok(ips);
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
                let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).filter(|ip| ip.is_ipv4()).collect();
                if ips.is_empty() {
                    return Err("System DNS returned no IPv4".into());
                }
                self.cache_set(host, ips.clone(), 60).await;
                Ok(ips)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn query_doh(
        &self,
        ip: Ipv4Addr,
        sni: &'static str,
        path: &str,
    ) -> Result<(Vec<IpAddr>, u64), String> {
        let fut = async {
            let tcp = TcpStream::connect((ip, 443))
                .await
                .map_err(|e| e.to_string())?;
            let _ = tcp.set_nodelay(true);
            let server_name = ServerName::try_from(sni).map_err(|e| e.to_string())?;
            let mut tls = self
                .tls_connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| e.to_string())?;

            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {sni}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| e.to_string())?;

            let mut buf = BytesMut::with_capacity(2048);
            tls.read_buf(&mut buf).await.map_err(|e| e.to_string())?;
            while tls.read_buf(&mut buf).await.unwrap_or(0) > 0 {}

            let text = std::str::from_utf8(&buf).map_err(|e| e.to_string())?;
            let body = text
                .split("\r\n\r\n")
                .nth(1)
                .ok_or("Invalid HTTP response")?;
            let json: serde_json::Value = serde_json::from_str(body).map_err(|e| e.to_string())?;
            let answers = json
                .get("Answer")
                .and_then(|v| v.as_array())
                .ok_or("No Answer")?;

            let mut ips = Vec::new();
            let mut min_ttl = 300u64;
            for a in answers {
                if a.get("type").and_then(|v| v.as_u64()) == Some(1) {
                    if let Some(data) = a.get("data").and_then(|v| v.as_str()) {
                        if let Ok(parsed) = data.parse::<Ipv4Addr>() {
                            let ip_addr = IpAddr::V4(parsed);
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
                return Err("No A records".into());
            }
            Ok((ips, min_ttl.clamp(60, 3600)))
        };

        tokio::time::timeout(DOH_TIMEOUT, fut)
            .await
            .map_err(|_| "DoH timeout".to_string())?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
