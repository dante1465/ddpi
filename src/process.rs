use std::process::{Command, Stdio};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Creates a `Command` for a background console utility.
/// On Windows, applies `CREATE_NO_WINDOW` so no black console window flashes.
pub fn hidden_command(program: &str, purpose: &str) -> Command {
    crate::logger::log_error("process", &format!("hidden: {program} ({purpose})"));
    let mut cmd = Command::new(program);
    cmd.stdin(Stdio::null());
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// Creates a `Command` for a legitimate GUI application (kept visible).
pub fn gui_command(program: &str, purpose: &str) -> Command {
    crate::logger::log_error("process", &format!("gui: {program} ({purpose})"));
    Command::new(program)
}
