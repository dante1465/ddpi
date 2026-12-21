use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub const DEFAULT_TLS_CHUNK_SIZE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitMode {
    RecordSplit(usize),
    SniSplit,
    TcpFrag(usize),
    Combo,
}

impl SplitMode {
    pub fn from_str_name(s: &str, chunk_size: usize) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "sni" | "sni-split" => Self::SniSplit,
            "frag" | "tcp-frag" | "tcp-frag-2" => Self::TcpFrag(2),
            "combo" => Self::Combo,
            "record-16" => Self::RecordSplit(16),
            "record-32" | "record" | "record-split" => Self::RecordSplit(chunk_size.clamp(8, 256)),
            _ => Self::RecordSplit(chunk_size.clamp(8, 256)),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::RecordSplit(16) => "record-16",
            Self::RecordSplit(_) => "record-32",
            Self::SniSplit => "sni-split",
            Self::TcpFrag(_) => "tcp-frag-2",
            Self::Combo => "combo",
        }
    }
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

fn find_sni_midpoint(payload: &[u8]) -> Option<usize> {
    if payload.len() < 43 || payload[0] != 0x01 {
        return None;
    }
    let mut off = 4 + 2 + 32; // Handshake header + version + random
    if off >= payload.len() {
        return None;
    }
    let sid_len = payload[off] as usize;
    off += 1 + sid_len;
    if off + 2 > payload.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    off += 2 + cs_len;
    if off >= payload.len() {
        return None;
    }
    let cm_len = payload[off] as usize;
    off += 1 + cm_len;
    if off + 2 > payload.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    off += 2;
    let end = (off + ext_len).min(payload.len());
    while off + 4 <= end {
        let ext_type = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let len = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
        off += 4;
        if ext_type == 0x0000 && off + 5 <= end {
            let name_len = u16::from_be_bytes([payload[off + 3], payload[off + 4]]) as usize;
            return Some(off + 5 + (name_len / 2));
        }
        off += len;
    }
    None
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
    let split_at = find_sni_midpoint(payload).unwrap_or(record_len / 2);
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

pub async fn send_with_mode(stream: &mut TcpStream, buf: &[u8], mode: SplitMode) -> std::io::Result<()> {
    match mode {
        SplitMode::RecordSplit(chunk) => {
            let out = split_tls_records(buf, chunk);
            stream.write_all(&out).await
        }
        SplitMode::SniSplit => {
            let out = split_tls_sni(buf);
            stream.write_all(&out).await
        }
        SplitMode::TcpFrag(first_bytes) => {
            let split_at = first_bytes.min(buf.len());
            if split_at > 0 && split_at < buf.len() {
                stream.write_all(&buf[..split_at]).await?;
                stream.flush().await?;
                stream.write_all(&buf[split_at..]).await
            } else {
                stream.write_all(buf).await
            }
        }
        SplitMode::Combo => {
            let sni_out = split_tls_sni(buf);
            let rec_out = split_tls_records(&sni_out, 16);
            stream.write_all(&rec_out).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_targets() {
        assert_eq!(parse_connect_target("discord.com:443"), Some(("discord.com".into(), 443)));
        assert_eq!(parse_connect_target("discord.com"), Some(("discord.com".into(), 443)));
        assert_eq!(parse_connect_target("162.159.135.232:8443"), Some(("162.159.135.232".into(), 8443)));
        assert_eq!(parse_connect_target("[::1]:443"), Some(("::1".into(), 443)));
    }

    #[test]
    fn parse_invalid_targets() {
        assert_eq!(parse_connect_target(""), None);
        assert_eq!(parse_connect_target("discord.com:0"), None);
        assert_eq!(parse_connect_target("discord.com:99999"), None);
        assert_eq!(parse_connect_target("discord.com:abc"), None);
        assert_eq!(parse_connect_target("[::1"), None);
    }

    #[test]
    fn split_tls_preserves_payload_and_trailing() {
        let payload: Vec<u8> = (0..150u8).collect();
        let trailing = b"TRAILING";
        let len_bytes = (payload.len() as u16).to_be_bytes();
        let mut input = vec![0x16, 0x03, 0x01, len_bytes[0], len_bytes[1]];
        input.extend_from_slice(&payload);
        input.extend_from_slice(trailing);

        let out = split_tls_records(&input, DEFAULT_TLS_CHUNK_SIZE);
        assert!(out.len() > input.len());

        let mut pos = 0;
        let mut reassembled = Vec::new();
        while pos < out.len() - trailing.len() {
            assert_eq!(out[pos], 0x16);
            assert_eq!(out[pos + 1], 0x03);
            assert_eq!(out[pos + 2], 0x01);
            let len = u16::from_be_bytes([out[pos + 3], out[pos + 4]]) as usize;
            assert!(len > 0 && len <= DEFAULT_TLS_CHUNK_SIZE);
            reassembled.extend_from_slice(&out[pos + 5..pos + 5 + len]);
            pos += 5 + len;
        }
        assert_eq!(reassembled, payload);
        assert_eq!(&out[pos..], trailing);
    }

    #[test]
    fn sni_split_preserves_payload() {
        let payload: Vec<u8> = (0..100u8).collect();
        let len_bytes = (payload.len() as u16).to_be_bytes();
        let mut input = vec![0x16, 0x03, 0x01, len_bytes[0], len_bytes[1]];
        input.extend_from_slice(&payload);
        let out = split_tls_sni(&input);
        assert_eq!(out.len(), input.len() + 5);
    }

    #[test]
    fn non_tls_passthrough() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(split_tls_records(req, DEFAULT_TLS_CHUNK_SIZE), req);
    }
}
