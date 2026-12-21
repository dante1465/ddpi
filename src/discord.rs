use std::fs;
#[cfg(not(target_os = "windows"))]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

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

pub fn ensure_discord_fail_open() {
    for dir in config_dirs() {
        let settings_path = dir.join("settings.json");
        let mut data = if let Ok(raw) = fs::read_to_string(&settings_path) {
            serde_json::from_str::<serde_json::Value>(&raw).unwrap_or_else(|_| serde_json::json!({}))
        } else {
            serde_json::json!({})
        };

        let Some(obj) = data.as_object_mut() else { continue };
        let already_ok = obj.get("SKIP_HOST_UPDATE").and_then(|v| v.as_bool()) == Some(true)
            && obj.get("DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS").and_then(|v| v.as_u64()) == Some(1);
        if already_ok {
            continue;
        }

        obj.insert("SKIP_HOST_UPDATE".into(), serde_json::Value::Bool(true));
        obj.insert("DESKTOP_TTI_UPDATE_CHECK_DEADLINE_MS".into(), serde_json::json!(1));

        let _ = fs::create_dir_all(&dir);
        if let Ok(serialized) = serde_json::to_string_pretty(&data) {
            let tmp = dir.join("settings.json.tmp");
            if fs::write(&tmp, &serialized).is_ok()
                && fs::rename(&tmp, &settings_path).is_err()
            {
                let _ = fs::remove_file(&tmp);
                let _ = fs::write(&settings_path, &serialized);
            }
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
            let Ok(entries) = fs::read_dir(&app_root) else { continue };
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
            ("/Applications/Discord.app/Contents/MacOS/Discord", "Discord"),
            ("/Applications/Discord PTB.app/Contents/MacOS/Discord PTB", "Discord PTB"),
            ("/Applications/Discord Canary.app/Contents/MacOS/Discord Canary", "Discord Canary"),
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
                    process_name: p.file_name().unwrap_or_default().to_string_lossy().to_string(),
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
    let Some(target) = find_discord_target() else { return };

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
        let Ok(current_exe) = std::env::current_exe() else { return };
        let Ok(user_profile) = std::env::var("USERPROFILE") else { return };
        let desktop_candidates = [
            PathBuf::from(&user_profile).join("OneDrive").join("Masaüstü"),
            PathBuf::from(&user_profile).join("OneDrive").join("Desktop"),
            PathBuf::from(&user_profile).join("Desktop"),
        ];
        let Some(desktop) = desktop_candidates.into_iter().find(|p| p.is_dir()) else { return };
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
            .map(|p| format!("$s.IconLocation='{}';", p.to_string_lossy().replace('\'', "''")))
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
        let Ok(current_exe) = std::env::current_exe() else { return };
        let Ok(home) = std::env::var("HOME") else { return };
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
