use std::process::{Command, Stdio};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn trace_enabled() -> bool {
    std::env::var("DDPI_TRACE_CHILD_PROCESSES").as_deref() == Ok("1")
}

fn log_launch(program: &str, purpose: &str, create_no_window: bool) {
    if trace_enabled() {
        let pid = std::process::id();
        crate::logger::log_info(
            "process_trace",
            &format!(
                "exe={program} purpose={purpose} parent_pid={pid} create_no_window={create_no_window}"
            ),
        );
    }
}

/// Creates a `Command` for a background console utility.
/// On Windows, applies `CREATE_NO_WINDOW` so no black console window flashes.
pub fn hidden_command(program: &str, purpose: &str) -> Command {
    log_launch(program, purpose, cfg!(target_os = "windows"));
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null());
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Creates a `Command` for a legitimate GUI application (kept visible).
pub fn gui_command(program: &str, purpose: &str) -> Command {
    log_launch(program, purpose, false);
    Command::new(program)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[test]
    fn no_direct_command_new_outside_process_rs() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for entry in fs::read_dir(&src_dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            if path.file_name().and_then(|n| n.to_str()) == Some("process.rs") {
                continue;
            }
            let content = fs::read_to_string(&path).expect("read rs file");
            for forbidden in [
                "Command::new(",
                "std::process::Command",
                "tokio::process::Command",
                "ShellExecute",
                "CreateProcess",
            ] {
                assert!(
                    !content.contains(forbidden),
                    "Forbidden direct process API `{forbidden}` found in {:?}; use crate::process",
                    path
                );
            }
        }
    }

    #[test]
    fn hidden_and_gui_command_construct() {
        let _ = hidden_command("echo", "unit_test_hidden");
        let _ = gui_command("echo", "unit_test_gui");
    }
}
