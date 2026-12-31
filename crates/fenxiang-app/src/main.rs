use std::process::ExitCode;

use fenxiang_radio::{ble_advertiser, hci_probe, wifi_direct};

const USAGE: &str = "usage: fenxiang-app poc-radio [--only hci|ble|wifidirect]";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    let (command, rest) = match args.split_first() {
        Some((command, rest)) => (command.as_str(), rest),
        None => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    if command != "poc-radio" {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }

    let mut only: Option<String> = None;
    let mut index = 0;
    while index < rest.len() {
        let arg = &rest[index];
        if arg == "--only" {
            index += 1;
            match rest.get(index) {
                Some(value) => only = Some(value.to_ascii_lowercase()),
                None => {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                }
            }
        } else if let Some(value) = arg.strip_prefix("--only=") {
            only = Some(value.to_ascii_lowercase());
        } else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
        index += 1;
    }

    let selected: Vec<&str> = match only.as_deref() {
        None => vec!["hci", "ble", "wifidirect"],
        Some("hci") => vec!["hci"],
        Some("ble") => vec!["ble"],
        Some("wifidirect") => vec!["wifidirect"],
        Some(other) => {
            eprintln!("unknown --only value: {other}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut all_ok = true;
    for module in selected {
        let result = match module {
            "hci" => hci_probe::run_read_only_probe(),
            "ble" => ble_advertiser::run_ble_probe().await,
            "wifidirect" => wifi_direct::run_wifi_direct_probe().await,
            _ => unreachable!(),
        };
        println!("{}", result.to_json_line());
        if result.status != "ok" {
            all_ok = false;
        }
    }

    if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
