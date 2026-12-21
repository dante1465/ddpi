#![cfg_attr(target_os = "macos", allow(dead_code))]

use std::fs;

use rustls::crypto::aws_lc_rs::default_provider;

const REPO_API: &str = "https://api.github.com/repos/dante1465/ddpi/releases/latest";

fn platform_asset_name() -> Option<&'static str> {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return Some("ddpi-windows-x64.exe");
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return Some("ddpi-linux-x64");
    #[allow(unreachable_code)]
    None
}

pub fn parse_sha256_for_asset(sums_txt: &str, asset_name: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?;
        let clean_file = file.trim_start_matches('*');
        if clean_file == asset_name
            && hash.len() == 64
            && hash.chars().all(|c| c.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

pub fn sha256_hex(data: &[u8]) -> String {
    let provider = default_provider();
    let _ = provider;
    // Use aws_lc_rs SHA256 via rustls's underlying provider or manual?
    // Wait: rustls::crypto::aws_lc_rs doesn't re-export digest directly, so let's check or use a tiny pure-Rust SHA256 or certutil/sha256sum?
    // Even better: pure-Rust 60-line SHA-256 has zero extra crates and works identically on Windows/Linux/macOS!
    pure_sha256_hex(data)
}

fn pure_sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn verify_sha256(data: &[u8], expected_hex: &str) -> bool {
    sha256_hex(data) == expected_hex.to_ascii_lowercase()
}

pub fn run_self_update(current_version: &str) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        let _ = current_version;
        Err("Automatic self-update is disabled on macOS. Download the latest release from: https://github.com/dante1465/ddpi/releases/latest".into())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let asset_name = platform_asset_name().ok_or("Unsupported platform for self-update")?;
        let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;

        let mut cmd = crate::process::hidden_command("curl", "updater_query_release");
        cmd.args(["-fsSL", "-H", "User-Agent: ddpi-updater", REPO_API]);
        let output = cmd
            .output()
            .map_err(|e| format!("Failed to run curl: {e}"))?;
        if !output.status.success() {
            return Err("Failed to query GitHub Releases".into());
        }

        let json: serde_json::Value =
            serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
        let tag = json
            .get("tag_name")
            .and_then(|v| v.as_str())
            .ok_or("Missing tag_name in release")?;
        let latest_ver = tag.trim_start_matches('v');

        if latest_ver == current_version || format!("{latest_ver}.0") == current_version {
            return Ok(format!("Already up to date (v{latest_ver})."));
        }

        let assets = json
            .get("assets")
            .and_then(|v| v.as_array())
            .ok_or("Missing assets in release")?;
        let download_url = assets
            .iter()
            .find(|a| a.get("name").and_then(|v| v.as_str()) == Some(asset_name))
            .and_then(|a| a.get("browser_download_url").and_then(|v| v.as_str()))
            .ok_or_else(|| format!("Asset {asset_name} not found in {tag}"))?;

        let sums_url = assets
            .iter()
            .find(|a| a.get("name").and_then(|v| v.as_str()) == Some("SHA256SUMS.txt"))
            .and_then(|a| a.get("browser_download_url").and_then(|v| v.as_str()))
            .ok_or("SHA256SUMS.txt not found in release; aborting update")?;

        let sums_out = crate::process::hidden_command("curl", "updater_download_sums")
            .args(["-fsSL", sums_url])
            .output()
            .map_err(|e| format!("Failed to download SHA256SUMS.txt: {e}"))?;
        if !sums_out.status.success() {
            return Err("Failed to download SHA256SUMS.txt; aborting update".into());
        }
        let sums_txt = String::from_utf8_lossy(&sums_out.stdout);
        let expected_hash = parse_sha256_for_asset(&sums_txt, asset_name)
            .ok_or_else(|| format!("{asset_name} not listed in SHA256SUMS.txt; aborting update"))?;

        let tmp_path = current_exe.with_extension("new");
        let dl = crate::process::hidden_command("curl", "updater_download_binary")
            .args(["-fsSL", "-o"])
            .arg(&tmp_path)
            .arg(download_url)
            .status()
            .map_err(|e| e.to_string())?;

        if !dl.success() {
            let _ = fs::remove_file(&tmp_path);
            return Err("Failed to download release binary".into());
        }

        let downloaded_bytes = fs::read(&tmp_path).map_err(|e| e.to_string())?;
        if !verify_sha256(&downloaded_bytes, &expected_hash) {
            let _ = fs::remove_file(&tmp_path);
            return Err("SHA-256 checksum mismatch; aborting update".into());
        }

        #[cfg(not(target_os = "windows"))]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
            fs::rename(&tmp_path, &current_exe).map_err(|e| e.to_string())?;
        }

        #[cfg(target_os = "windows")]
        {
            let old_path = current_exe.with_extension("old");
            let _ = fs::remove_file(&old_path);
            fs::rename(&current_exe, &old_path).map_err(|e| e.to_string())?;
            if let Err(e) = fs::rename(&tmp_path, &current_exe) {
                let _ = fs::rename(&old_path, &current_exe);
                return Err(e.to_string());
            }
        }

        Ok(format!("Updated ddpi to {tag} (SHA-256 verified)."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector_and_mismatch() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_sha256(b"abc", expected));
        assert!(!verify_sha256(b"abcd", expected));
    }

    #[test]
    fn parse_sha256sums_handles_missing_asset() {
        let txt =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  ddpi-linux-x64\n";
        assert!(parse_sha256_for_asset(txt, "ddpi-linux-x64").is_some());
        assert!(parse_sha256_for_asset(txt, "ddpi-windows-x64.exe").is_none());
    }
}
