use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub const DEFAULT_TLS_CHUNK_SIZE: usize = 32;
const ECH_EXTENSION_TYPE: u16 = 0xfe0d;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitMode {
    None,
    RecordSplit(usize),
    SniSplit,
    SniSmallChunks,
    RandomSplit,
    TcpFrag(usize),
    Combo,
    TlsAndTcpCombo,
}

impl SplitMode {
    pub fn from_str_name(s: &str, chunk_size: usize) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "direct" => Self::None,
            "sni" | "sni-split" => Self::SniSplit,
            "sni-small" => Self::SniSmallChunks,
            "random" | "random-split" => Self::RandomSplit,
            "tcp-frag-1" | "frag-1" => Self::TcpFrag(1),
            "frag" | "tcp-frag" | "tcp-frag-2" => Self::TcpFrag(2),
            "combo" => Self::Combo,
            "tls-tcp-combo" => Self::TlsAndTcpCombo,
            "record-16" => Self::RecordSplit(16),
            "record-32" | "record" | "record-split" => Self::RecordSplit(chunk_size.clamp(8, 256)),
            _ => Self::RecordSplit(chunk_size.clamp(8, 256)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RecordSplit(16) => "record-16",
            Self::RecordSplit(_) => "record-32",
            Self::SniSplit => "sni-split",
            Self::SniSmallChunks => "sni-small",
            Self::RandomSplit => "random-split",
            Self::TcpFrag(1) => "tcp-frag-1",
            Self::TcpFrag(_) => "tcp-frag-2",
            Self::Combo => "combo",
            Self::TlsAndTcpCombo => "tls-tcp-combo",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub sni_range: Option<(usize, usize)>,
    pub has_ech: bool,
}

pub fn parse_connect_target(authority: &str) -> Option<(String, u16)> {
    if authority.is_empty() {
        return None;
    }

    let (host, port_str) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let h = &authority[1..close];
        let rest = &authority[close + 1..];
        let p = if let Some(stripped) = rest.strip_prefix(':') {
            stripped
        } else if rest.is_empty() {
            "443"
        } else {
            return None;
        };
        (h, p)
    } else if let Some(colon) = authority.rfind(':') {
        (&authority[..colon], &authority[colon + 1..])
    } else {
        (authority, "443")
    };

    if host.is_empty() {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

/// Safely parses a TLS Handshake ClientHello payload (starting at handshake type 0x01).
/// Handles GREASE/unknown extensions, missing SNI, and detects ECH (0xfe0d) without crashing.
pub fn parse_client_hello(payload: &[u8]) -> Option<ParsedClientHello> {
    if payload.len() < 42 || payload[0] != 0x01 {
        return None;
    }
    let hs_len =
        ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    if 4 + hs_len > payload.len() {
        return None;
    }
    let body = &payload[4..4 + hs_len];
    if body.len() < 34 {
        return None;
    }

    let mut off = 2 + 32; // legacy_version + random
    let sid_len = *body.get(off)? as usize;
    off = off.checked_add(1)?.checked_add(sid_len)?;

    let cs_hi = *body.get(off)? as usize;
    let cs_lo = *body.get(off + 1)? as usize;
    let cs_len = (cs_hi << 8) | cs_lo;
    off = off.checked_add(2)?.checked_add(cs_len)?;

    let cm_len = *body.get(off)? as usize;
    off = off.checked_add(1)?.checked_add(cm_len)?;

    if off == body.len() {
        return Some(ParsedClientHello {
            sni_range: None,
            has_ech: false,
        });
    }

    let ext_hi = *body.get(off)? as usize;
    let ext_lo = *body.get(off + 1)? as usize;
    let ext_len = (ext_hi << 8) | ext_lo;
    off = off.checked_add(2)?;
    let ext_end = off.checked_add(ext_len)?;
    if ext_end > body.len() {
        return None;
    }

    let mut sni_range = None;
    let mut has_ech = false;

    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[off], body[off + 1]]);
        let len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off.checked_add(len).is_none_or(|e| e > ext_end) {
            break;
        }
        if ext_type == ECH_EXTENSION_TYPE {
            has_ech = true;
        } else if ext_type == 0x0000 && len >= 5 {
            let name_len = u16::from_be_bytes([body[off + 3], body[off + 4]]) as usize;
            if 5 + name_len <= len {
                let abs_start = 4 + off + 5;
                sni_range = Some((abs_start, abs_start + name_len));
            }
        }
        off += len;
    }

    Some(ParsedClientHello { sni_range, has_ech })
}

pub fn split_tls_records(buf: &[u8], chunk_size: usize) -> Vec<u8> {
    let chunk_size = chunk_size.clamp(8, 256);
    if buf.len() <= 10 || buf[0] != 0x16 || buf[1] != 0x03 {
        return buf.to_vec();
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len <= chunk_size || buf.len() < 5 + record_len {
        return buf.to_vec();
    }

    let ver_major = buf[1];
    let ver_minor = buf[2];
    let trailing = &buf[5 + record_len..];
    let num_chunks = record_len.div_ceil(chunk_size);

    let mut out = Vec::with_capacity(record_len + num_chunks * 5 + trailing.len());
    let mut offset = 5;
    let mut remaining = record_len;

    while remaining > 0 {
        let chunk_len = remaining.min(chunk_size);
        let len_bytes = (chunk_len as u16).to_be_bytes();
        out.extend_from_slice(&[0x16, ver_major, ver_minor, len_bytes[0], len_bytes[1]]);
        out.extend_from_slice(&buf[offset..offset + chunk_len]);
        offset += chunk_len;
        remaining -= chunk_len;
    }
    out.extend_from_slice(trailing);
    out
}

pub fn split_tls_sni(buf: &[u8]) -> Vec<u8> {
    if buf.len() <= 10 || buf[0] != 0x16 || buf[1] != 0x03 {
        return buf.to_vec();
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len <= 20 || buf.len() < 5 + record_len {
        return buf.to_vec();
    }
    let payload = &buf[5..5 + record_len];
    let split_at = parse_client_hello(payload)
        .and_then(|p| p.sni_range)
        .map(|(s, e)| (s + e) / 2)
        .unwrap_or(record_len / 2);
    if split_at == 0 || split_at >= record_len {
        return buf.to_vec();
    }

    let ver_major = buf[1];
    let ver_minor = buf[2];
    let trailing = &buf[5 + record_len..];
    let p1 = &payload[..split_at];
    let p2 = &payload[split_at..];
    let l1 = (p1.len() as u16).to_be_bytes();
    let l2 = (p2.len() as u16).to_be_bytes();

    let mut out = Vec::with_capacity(buf.len() + 5);
    out.extend_from_slice(&[0x16, ver_major, ver_minor, l1[0], l1[1]]);
    out.extend_from_slice(p1);
    out.extend_from_slice(&[0x16, ver_major, ver_minor, l2[0], l2[1]]);
    out.extend_from_slice(p2);
    out.extend_from_slice(trailing);
    out
}

pub fn split_tls_sni_small(buf: &[u8]) -> Vec<u8> {
    if buf.len() <= 10 || buf[0] != 0x16 || buf[1] != 0x03 {
        return buf.to_vec();
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len <= 20 || buf.len() < 5 + record_len {
        return buf.to_vec();
    }
    let payload = &buf[5..5 + record_len];
    let (sni_start, sni_end) = parse_client_hello(payload)
        .and_then(|p| p.sni_range)
        .unwrap_or((record_len / 3, (record_len * 2) / 3));
    let ver_major = buf[1];
    let ver_minor = buf[2];
    let trailing = &buf[5 + record_len..];

    let mut out = Vec::with_capacity(buf.len() + 64);
    let mut push_rec = |slice: &[u8]| {
        if slice.is_empty() {
            return;
        }
        let lb = (slice.len() as u16).to_be_bytes();
        out.extend_from_slice(&[0x16, ver_major, ver_minor, lb[0], lb[1]]);
        out.extend_from_slice(slice);
    };

    push_rec(&payload[..sni_start]);
    for chunk in payload[sni_start..sni_end].chunks(4) {
        push_rec(chunk);
    }
    push_rec(&payload[sni_end..]);
    out.extend_from_slice(trailing);
    out
}

pub fn split_tls_random(buf: &[u8]) -> Vec<u8> {
    if buf.len() <= 10 || buf[0] != 0x16 || buf[1] != 0x03 {
        return buf.to_vec();
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record_len <= 16 || buf.len() < 5 + record_len {
        return buf.to_vec();
    }
    let ver_major = buf[1];
    let ver_minor = buf[2];
    let payload = &buf[5..5 + record_len];
    let trailing = &buf[5 + record_len..];

    // Deterministic LCG seeded from record length for reproducible testing
    let mut seed = record_len.wrapping_mul(2654435761) ^ 0x9e3779b9;
    let mut out = Vec::with_capacity(buf.len() + 64);
    let mut off = 0;
    while off < payload.len() {
        seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
        let step = 8 + ((seed >> 16) % 29);
        let end = (off + step).min(payload.len());
        let slice = &payload[off..end];
        let lb = (slice.len() as u16).to_be_bytes();
        out.extend_from_slice(&[0x16, ver_major, ver_minor, lb[0], lb[1]]);
        out.extend_from_slice(slice);
        off = end;
    }
    out.extend_from_slice(trailing);
    out
}

pub fn transform_hello(buf: &[u8], mode: SplitMode) -> Vec<u8> {
    match mode {
        SplitMode::None | SplitMode::TcpFrag(_) => buf.to_vec(),
        SplitMode::RecordSplit(chunk) => split_tls_records(buf, chunk),
        SplitMode::SniSplit => split_tls_sni(buf),
        SplitMode::SniSmallChunks => split_tls_sni_small(buf),
        SplitMode::RandomSplit => split_tls_random(buf),
        SplitMode::Combo => {
            let sni_out = split_tls_sni(buf);
            split_tls_records(&sni_out, 16)
        }
        SplitMode::TlsAndTcpCombo => split_tls_records(buf, 16),
    }
}

pub async fn send_with_mode(
    stream: &mut TcpStream,
    buf: &[u8],
    mode: SplitMode,
) -> std::io::Result<()> {
    let out = transform_hello(buf, mode);
    let split_prefix = match mode {
        SplitMode::TcpFrag(n) => Some(n),
        SplitMode::TlsAndTcpCombo => Some(2),
        _ => None,
    };
    if let Some(n) = split_prefix {
        let split_at = n.min(out.len());
        if split_at > 0 && split_at < out.len() {
            stream.write_all(&out[..split_at]).await?;
            stream.flush().await?;
            return stream.write_all(&out[split_at..]).await;
        }
    }
    stream.write_all(&out).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_hello(
        sni: Option<&str>,
        include_grease: bool,
        include_ech: bool,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        if include_grease {
            exts.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x00]);
        }
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let sni_len = 5 + hb.len();
            exts.extend_from_slice(&[0x00, 0x00]);
            exts.extend_from_slice(&(sni_len as u16).to_be_bytes());
            exts.extend_from_slice(&((sni_len - 2) as u16).to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }
        if include_ech {
            exts.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x02, 0x00, 0x00]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0xc0, 0x2f]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn parses_sni_grease_and_ech_safely() {
        let hs = build_synthetic_hello(Some("discord.com"), true, true);
        let parsed = parse_client_hello(&hs).unwrap();
        assert!(parsed.has_ech);
        let (s, e) = parsed.sni_range.unwrap();
        assert_eq!(&hs[s..e], b"discord.com");

        let no_sni = build_synthetic_hello(None, true, false);
        let parsed_no_sni = parse_client_hello(&no_sni).unwrap();
        assert!(parsed_no_sni.sni_range.is_none());
        assert!(!parsed_no_sni.has_ech);

        assert!(parse_client_hello(&[0x01, 0xff, 0xff, 0xff]).is_none());
    }

    #[test]
    fn split_mode_round_trip() {
        let modes = [
            SplitMode::None,
            SplitMode::RecordSplit(32),
            SplitMode::RecordSplit(16),
            SplitMode::SniSplit,
            SplitMode::SniSmallChunks,
            SplitMode::RandomSplit,
            SplitMode::TcpFrag(1),
            SplitMode::TcpFrag(2),
            SplitMode::Combo,
            SplitMode::TlsAndTcpCombo,
        ];
        for m in modes {
            assert_eq!(SplitMode::from_str_name(m.as_str(), 32), m);
        }
    }

    #[test]
    fn parse_valid_and_invalid_targets() {
        assert_eq!(
            parse_connect_target("discord.com:443"),
            Some(("discord.com".into(), 443))
        );
        assert_eq!(parse_connect_target("[::1]:443"), Some(("::1".into(), 443)));
        assert_eq!(parse_connect_target(""), None);
        assert_eq!(parse_connect_target("discord.com:0"), None);
        assert_eq!(parse_connect_target("discord.com:99999"), None);
    }

    #[test]
    fn split_tls_preserves_payload_and_trailing() {
        let hs = build_synthetic_hello(Some("discord.com"), true, false);
        let trailing = b"TRAILING";
        let len_bytes = (hs.len() as u16).to_be_bytes();
        let mut input = vec![0x16, 0x03, 0x01, len_bytes[0], len_bytes[1]];
        input.extend_from_slice(&hs);
        input.extend_from_slice(trailing);

        let out = split_tls_records(&input, DEFAULT_TLS_CHUNK_SIZE);
        assert!(out.len() > input.len());

        let mut pos = 0;
        let mut reassembled = Vec::new();
        while pos < out.len() - trailing.len() {
            assert_eq!(out[pos], 0x16);
            let len = u16::from_be_bytes([out[pos + 3], out[pos + 4]]) as usize;
            assert!(len > 0 && len <= DEFAULT_TLS_CHUNK_SIZE);
            reassembled.extend_from_slice(&out[pos + 5..pos + 5 + len]);
            pos += 5 + len;
        }
        assert_eq!(reassembled, hs);
        assert_eq!(&out[pos..], trailing);
    }

    #[test]
    fn non_tls_passthrough() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(split_tls_records(req, DEFAULT_TLS_CHUNK_SIZE), req);
    }
}
