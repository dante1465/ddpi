use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

const MAX_LOG_BYTES: u64 = 512 * 1024;
static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn log_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    return std::env::var("APPDATA")
        .ok()
        .map(|a| PathBuf::from(a).join("ddpi").join("ddpi.log"));
    #[cfg(not(target_os = "windows"))]
    return std::env::var("HOME").ok().map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("ddpi")
            .join("ddpi.log")
    });
}

pub fn log_info(context: &str, msg: &str) {
    write_log_line("INFO", context, msg);
}

pub fn log_error(context: &str, msg: &str) {
    write_log_line("ERROR", context, msg);
}

fn write_log_line(level: &str, context: &str, msg: &str) {
    let Some(path) = log_path() else { return };
    let Ok(_guard) = LOG_LOCK.lock() else { return };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() >= MAX_LOG_BYTES {
            let b2 = path.with_extension("log.2");
            let b1 = path.with_extension("log.1");
            let _ = fs::remove_file(&b2);
            let _ = fs::rename(&b1, &b2);
            let _ = fs::rename(&path, &b1);
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let _ = writeln!(file, "[{ts_ms}] [{level}] [{context}] {msg}");
    }
}
