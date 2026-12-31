#![cfg_attr(not(test), windows_subsystem = "windows")]

mod cli;
mod dialogs;
mod shell_send_pipe;
mod startup_log;
mod toast_notifier;
mod tray;
mod web_ui;

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(windows)]
    unsafe {
        let _ = windows::Win32::System::Console::AttachConsole(
            windows::Win32::System::Console::ATTACH_PARENT_PROCESS,
        );
    }

    startup_log::write("main_start");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = cli::run(args).await;
    ExitCode::from(code as u8)
}
