use std::fs;
use std::process::Command;

const REPO_API: &str = "https://api.github.com/repos/dante1465/discord-bypass/releases/latest";

fn platform_asset_name() -> Option<&'static str> {
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return Some("ddpi-windows-x64.exe");
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return Some("ddpi-linux-x64");
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    return Some("ddpi-macos-x64");
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return Some("ddpi-macos-arm64");
    #[allow(unreachable_code)]
    None
}

pub fn run_self_update(current_version: &str) -> Result<String, String> {
    let asset_name = platform_asset_name().ok_or("Unsupported platform for self-update")?;
    let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;

    let mut cmd = Command::new("curl");
    cmd.args(["-fsSL", "-H", "User-Agent: ddpi-updater", REPO_API]);
    let output = cmd.output().map_err(|e| format!("Failed to run curl: {e}"))?;
    if !output.status.success() {
        return Err("Failed to query GitHub Releases".into());
    }

    let json: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|e| e.to_string())?;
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

    let tmp_path = current_exe.with_extension("new");
    let dl = Command::new("curl")
        .args(["-fsSL", "-o"])
        .arg(&tmp_path)
        .arg(download_url)
        .status()
        .map_err(|e| e.to_string())?;

    if !dl.success() {
        let _ = fs::remove_file(&tmp_path);
        return Err("Failed to download release binary".into());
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

    Ok(format!("Updated ddpi to {tag}."))
}
