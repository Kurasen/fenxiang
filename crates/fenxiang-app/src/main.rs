#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app_backend;
mod cli;
mod dialogs;
mod native_ui;
mod shell_send_pipe;
mod startup_log;
mod toast_notifier;
mod tray;

use std::process::ExitCode;

fn should_attach_parent_console(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some(
            "--version"
                | "--install-service"
                | "--uninstall-service"
                | "--import-dir"
                | "--probe-bt"
                | "--probe-lan"
                | "--probe-p2p-gc"
                | "--probe-modem"
                | "--discover"
                | "--send"
                | "poc-radio"
        )
    )
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    #[cfg(windows)]
    if should_attach_parent_console(&args) {
        unsafe {
            let _ = windows::Win32::System::Console::AttachConsole(
                windows::Win32::System::Console::ATTACH_PARENT_PROCESS,
            );
        }
    }

    startup_log::write("main_start");
    let code = cli::run(args).await;
    ExitCode::from(code as u8)
}

#[cfg(test)]
mod tests {
    use super::should_attach_parent_console;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn attaches_console_only_for_cli_interactive_or_diagnostic_commands() {
        for command in [
            "--version",
            "--install-service",
            "--uninstall-service",
            "--import-dir",
            "--probe-bt",
            "--probe-lan",
            "--probe-p2p-gc",
            "--probe-modem",
            "--discover",
            "--send",
            "poc-radio",
        ] {
            assert!(
                should_attach_parent_console(&args(&[command])),
                "expected attach for {command}"
            );
        }
    }

    #[test]
    fn does_not_attach_console_for_tray_background_popup_or_unknown_modes() {
        assert!(!should_attach_parent_console(&args(&[])));
        for command in [
            "--service",
            "--updated",
            "--notify",
            "--shell-send",
            "--auto-setup",
            "--apply-update",
            "--migrate-service",
            "--unknown",
            "unknown",
            "",
        ] {
            assert!(
                !should_attach_parent_console(&args(&[command])),
                "expected no attach for {command}"
            );
        }
        assert!(!should_attach_parent_console(&args(&["--notify", "--version"])));
    }
}
