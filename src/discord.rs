use std::fs;
#[cfg(not(target_os = "windows"))]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use crate::logger;

const KEY_SKIP: &str = "SKIP_HOST_UPDATE";
const KEY_DEADLINE: &str = "DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS";

struct DiscordTarget {
    exe_path: PathBuf,
    process_name: String,
}

fn config_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(target_os = "windows")]
    if let Ok(appdata) = std::env::var("APPDATA") {
        let base = PathBuf::from(appdata);
        for name in ["discord", "discordptb", "discordcanary"] {
            let p = base.join(name);
            if p.exists() || name == "discord" {
                dirs.push(p);
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        let base = PathBuf::from(home).join("Library/Application Support");
        for name in ["discord", "discordptb", "discordcanary"] {
            let p = base.join(name);
            if p.exists() || name == "discord" {
                dirs.push(p);
            }
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(home) = std::env::var("HOME") {
        let base = std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(home).join(".config"));
        for name in ["discord", "discordptb", "discordcanary"] {
            let p = base.join(name);
            if p.exists() || name == "discord" {
                dirs.push(p);
            }
        }
    }
    dirs
}

fn backup_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    return std::env::var("APPDATA")
        .ok()
        .map(|a| PathBuf::from(a).join("ddpi").join("backup.json"));
    #[cfg(not(target_os = "windows"))]
    return std::env::var("HOME").ok().map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("ddpi")
            .join("backup.json")
    });
}

fn atomic_write(path: &PathBuf, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        fs::write(path, content).map_err(|_| e.to_string())?;
    }
    Ok(())
}

pub fn ensure_fail_open_in_dir(
    dir: &std::path::Path,
    backup_file: &std::path::Path,
) -> Result<(), String> {
    let settings_path = dir.join("settings.json");
    let mut data = if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path).map_err(|e| e.to_string())?;
        serde_json::from_str::<serde_json::Value>(&raw)
            .map_err(|e| format!("Refusing to overwrite corrupted settings.json: {e}"))?
    } else {
        serde_json::json!({})
    };

    let obj = data
        .as_object_mut()
        .ok_or("settings.json is not a JSON object")?;
    let already_ok = obj.get(KEY_SKIP).and_then(|v| v.as_bool()) == Some(true)
        && obj.get(KEY_DEADLINE).and_then(|v| v.as_u64()) == Some(1);

    // Only write backup if it does not already exist
    if !backup_file.exists() {
        let backup = if already_ok {
            serde_json::json!({
                KEY_SKIP: serde_json::Value::Null,
                KEY_DEADLINE: serde_json::Value::Null,
            })
        } else {
            serde_json::json!({
                KEY_SKIP: obj.get(KEY_SKIP).cloned().unwrap_or(serde_json::Value::Null),
                KEY_DEADLINE: obj.get(KEY_DEADLINE).cloned().unwrap_or(serde_json::Value::Null),
            })
        };
        if let Ok(b_str) = serde_json::to_string_pretty(&backup) {
            atomic_write(&backup_file.to_path_buf(), &b_str)?;
        }
    }

    if already_ok {
        return Ok(());
    }

    obj.insert(KEY_SKIP.into(), serde_json::Value::Bool(true));
    obj.insert(KEY_DEADLINE.into(), serde_json::json!(1));

    let serialized = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
    atomic_write(&settings_path, &serialized)
}

pub fn restore_fail_open_in_dir(
    dir: &std::path::Path,
    backup_file: &std::path::Path,
) -> Result<(), String> {
    if !backup_file.exists() {
        return Ok(());
    }
    let backup_raw = fs::read_to_string(backup_file).map_err(|e| e.to_string())?;
    let backup_val: serde_json::Value =
        serde_json::from_str(&backup_raw).map_err(|e| e.to_string())?;
    let backup_obj = backup_val.as_object().ok_or("Invalid backup.json")?;

    let settings_path = dir.join("settings.json");
    if settings_path.exists() {
        let raw = fs::read_to_string(&settings_path).map_err(|e| e.to_string())?;
        let mut data: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| format!("Refusing to overwrite corrupted settings.json: {e}"))?;
        if let Some(obj) = data.as_object_mut() {
            for key in [KEY_SKIP, KEY_DEADLINE] {
                match backup_obj.get(key) {
                    Some(v) if !v.is_null() => {
                        obj.insert(key.into(), v.clone());
                    }
                    _ => {
                        obj.remove(key);
                    }
                }
            }
            let serialized = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
            atomic_write(&settings_path, &serialized)?;
        }
    }
    let _ = fs::remove_file(backup_file);
    Ok(())
}

pub fn ensure_discord_fail_open() {
    let Some(b_path) = backup_path() else { return };
    for dir in config_dirs() {
        let dir_backup = if dir.file_name().and_then(|n| n.to_str()) == Some("discord") {
            b_path.clone()
        } else {
            b_path.with_file_name(format!(
                "backup-{}.json",
                dir.file_name().and_then(|n| n.to_str()).unwrap_or("other")
            ))
        };
        if let Err(e) = ensure_fail_open_in_dir(&dir, &dir_backup) {
            logger::log_error("discord", &e);
        }
    }
}

pub fn restore_discord_settings() {
    let Some(b_path) = backup_path() else { return };
    for dir in config_dirs() {
        let dir_backup = if dir.file_name().and_then(|n| n.to_str()) == Some("discord") {
            b_path.clone()
        } else {
            b_path.with_file_name(format!(
                "backup-{}.json",
                dir.file_name().and_then(|n| n.to_str()).unwrap_or("other")
            ))
        };
        if let Err(e) = restore_fail_open_in_dir(&dir, &dir_backup) {
            logger::log_error("discord", &e);
        }
    }
}

fn find_discord_target() -> Option<DiscordTarget> {
    #[cfg(target_os = "windows")]
    {
        let local = std::env::var("LOCALAPPDATA").ok()?;
        let base = PathBuf::from(local);
        for (dir_name, exe_name) in [
            ("Discord", "Discord.exe"),
            ("DiscordPTB", "DiscordPTB.exe"),
            ("DiscordCanary", "DiscordCanary.exe"),
        ] {
            let app_root = base.join(dir_name);
            let Ok(entries) = fs::read_dir(&app_root) else {
                continue;
            };
            let mut versions: Vec<(Vec<u32>, PathBuf)> = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.starts_with("app-") {
                    continue;
                }
                let exe = entry.path().join(exe_name);
                if exe.is_file() {
                    let parts = name[4..]
                        .split('.')
                        .map(|s| s.parse::<u32>().unwrap_or(0))
                        .collect();
                    versions.push((parts, exe));
                }
            }
            versions.sort_by(|a, b| b.0.cmp(&a.0));
            if let Some((_, exe_path)) = versions.into_iter().next() {
                return Some(DiscordTarget {
                    exe_path,
                    process_name: exe_name.to_string(),
                });
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        for (app, bin) in [
            (
                "/Applications/Discord.app/Contents/MacOS/Discord",
                "Discord",
            ),
            (
                "/Applications/Discord PTB.app/Contents/MacOS/Discord PTB",
                "Discord PTB",
            ),
            (
                "/Applications/Discord Canary.app/Contents/MacOS/Discord Canary",
                "Discord Canary",
            ),
        ] {
            let p = Path::new(app);
            if p.is_file() {
                return Some(DiscordTarget {
                    exe_path: p.to_path_buf(),
                    process_name: bin.to_string(),
                });
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    {
        for bin in [
            "discord",
            "discord-ptb",
            "discord-canary",
            "/usr/bin/discord",
            "/opt/discord/Discord",
        ] {
            let p = Path::new(bin);
            if p.is_file() || (!bin.contains('/') && which_exists(bin)) {
                return Some(DiscordTarget {
                    exe_path: p.to_path_buf(),
                    process_name: p
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string(),
                });
            }
        }
        None
    }
}

#[cfg(target_os = "linux")]
fn which_exists(bin: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if Path::new(dir).join(bin).is_file() {
                return true;
            }
        }
    }
    false
}

pub fn launch_discord_clean(kill_existing: bool, port: u16) {
    ensure_discord_fail_open();
    let Some(target) = find_discord_target() else {
        return;
    };

    if kill_existing {
        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            let _ = Command::new("taskkill.exe")
                .args(["/F", "/IM", &target.process_name])
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = Command::new("pkill")
                .args(["-x", &target.process_name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    let _ = Command::new(&target.exe_path)
        .arg(format!("--proxy-server=http://127.0.0.1:{port}"))
        .arg("--disable-quic")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

pub fn launch_browser_isolated(port: u16) {
    let profile_dir = std::env::temp_dir().join("ddpi-browser-profile");
    let _ = fs::create_dir_all(&profile_dir);

    #[cfg(target_os = "windows")]
    let candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    ];
    #[cfg(target_os = "macos")]
    let candidates = [
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
    ];
    #[cfg(target_os = "linux")]
    let candidates = [
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/brave-browser",
        "/usr/bin/microsoft-edge",
    ];

    for bin in candidates {
        if PathBuf::from(bin).is_file() {
            let _ = Command::new(bin)
                .arg(format!("--proxy-server=http://127.0.0.1:{port}"))
                .arg("--disable-quic")
                .arg(format!("--user-data-dir={}", profile_dir.to_string_lossy()))
                .arg("https://discord.com/app")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            return;
        }
    }
}

pub fn ensure_desktop_shortcut() {
    #[cfg(target_os = "windows")]
    {
        let Ok(current_exe) = std::env::current_exe() else {
            return;
        };
        let Ok(user_profile) = std::env::var("USERPROFILE") else {
            return;
        };
        let desktop_candidates = [
            PathBuf::from(&user_profile)
                .join("OneDrive")
                .join("Masaüstü"),
            PathBuf::from(&user_profile)
                .join("OneDrive")
                .join("Desktop"),
            PathBuf::from(&user_profile).join("Desktop"),
        ];
        let Some(desktop) = desktop_candidates.into_iter().find(|p| p.is_dir()) else {
            return;
        };
        let lnk_path = desktop.join("ddpi.lnk");
        if lnk_path.exists() {
            return;
        }
        let icon_path = std::env::var("LOCALAPPDATA")
            .map(|l| PathBuf::from(l).join("Discord").join("app.ico"))
            .ok()
            .filter(|p| p.is_file());

        let exe_str = current_exe.to_string_lossy().replace('\'', "''");
        let lnk_str = lnk_path.to_string_lossy().replace('\'', "''");
        let work_dir = current_exe
            .parent()
            .map(|p| p.to_string_lossy().replace('\'', "''"))
            .unwrap_or_default();
        let icon_stmt = icon_path
            .map(|p| {
                format!(
                    "$s.IconLocation='{}';",
                    p.to_string_lossy().replace('\'', "''")
                )
            })
            .unwrap_or_default();

        let ps = format!(
            "$s=(New-Object -COM WScript.Shell).CreateShortcut('{lnk_str}');$s.TargetPath='{exe_str}';$s.WorkingDirectory='{work_dir}';{icon_stmt}$s.Save()"
        );
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    #[cfg(target_os = "linux")]
    {
        let Ok(current_exe) = std::env::current_exe() else {
            return;
        };
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let apps_dir = PathBuf::from(&home).join(".local/share/applications");
        let desktop_file = apps_dir.join("ddpi.desktop");
        if desktop_file.exists() {
            return;
        }
        let _ = fs::create_dir_all(&apps_dir);
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=ddpi\nExec={}\nIcon=discord\nTerminal=false\nCategories=Network;\n",
            current_exe.to_string_lossy()
        );
        let _ = fs::write(&desktop_file, content);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_and_restore_preserves_and_removes_keys() {
        let tmp = std::env::temp_dir().join("ddpi-test-backup-1");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let settings = tmp.join("settings.json");
        let backup = tmp.join("backup.json");

        fs::write(
            &settings,
            r#"{"IS_MAXIMIZED":true,"SKIP_HOST_UPDATE":false}"#,
        )
        .unwrap();
        ensure_fail_open_in_dir(&tmp, &backup).unwrap();

        let modified: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(modified["SKIP_HOST_UPDATE"], true);
        assert_eq!(modified["DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS"], 1);

        // Second call must NOT overwrite backup.json
        ensure_fail_open_in_dir(&tmp, &backup).unwrap();

        restore_fail_open_in_dir(&tmp, &backup).unwrap();
        let restored: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(restored["IS_MAXIMIZED"], true);
        assert_eq!(restored["SKIP_HOST_UPDATE"], false);
        assert!(restored
            .get("DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS")
            .is_none());
        assert!(!backup.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn refuses_to_overwrite_corrupted_settings() {
        let tmp = std::env::temp_dir().join("ddpi-test-corrupt-1");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let settings = tmp.join("settings.json");
        let backup = tmp.join("backup.json");

        fs::write(&settings, "{ invalid json !!!").unwrap();
        let res = ensure_fail_open_in_dir(&tmp, &backup);
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&settings).unwrap(), "{ invalid json !!!");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn backup_created_even_when_already_set_to_ddpi_values() {
        let tmp = std::env::temp_dir().join("ddpi-test-backup-already");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let settings = tmp.join("settings.json");
        let backup = tmp.join("backup.json");

        fs::write(
            &settings,
            r#"{"SKIP_HOST_UPDATE":true,"DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS":1}"#,
        )
        .unwrap();
        ensure_fail_open_in_dir(&tmp, &backup).unwrap();
        assert!(backup.exists());

        restore_fail_open_in_dir(&tmp, &backup).unwrap();
        let restored: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&settings).unwrap()).unwrap();
        assert!(restored.get("SKIP_HOST_UPDATE").is_none());
        assert!(restored
            .get("DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS")
            .is_none());
        let _ = fs::remove_dir_all(&tmp);
    }
}
