//! Port of `Fenxiang.App/StartupLog.cs`.
//!
//! Writes a minimal, secret-free trace to
//! `%LOCALAPPDATA%\Fenxiang\startup.log` by default. Only a UTC timestamp and
//! a fixed event tag are written; diagnostics never contain a file path,
//! Bluetooth address, key material or credential.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

static OVERRIDE_PATH: Mutex<Option<String>> = Mutex::new(None);
static SYNC: Mutex<()> = Mutex::new(());

/// Redirects trace lines to another file (for example the service log).
pub fn use_log_path(path: &str) {
    if let Ok(mut guard) = OVERRIDE_PATH.lock() {
        *guard = Some(path.to_string());
    }
}

fn resolve_path(explicit_path: Option<&str>) -> PathBuf {
    let target = explicit_path
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string())
        .or_else(|| {
            OVERRIDE_PATH
                .lock()
                .ok()
                .and_then(|guard| guard.as_ref().filter(|p| !p.is_empty()).cloned())
        });
    if let Some(target) = target {
        let path = PathBuf::from(target);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        return path;
    }

    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let directory = Path::new(&local).join("Fenxiang");
    let _ = fs::create_dir_all(&directory);
    directory.join("startup.log")
}

/// Clears the trace file; returns false on any error.
pub fn clear(explicit_path: Option<&str>) -> bool {
    let path = resolve_path(explicit_path);
    let Ok(_guard) = SYNC.lock() else {
        return false;
    };
    if path.exists() {
        if fs::write(&path, b"").is_err() {
            return false;
        }
    }
    true
}

/// Appends one fixed event tag with a UTC timestamp. Never fails the caller.
pub fn write(event_tag: &str) {
    let path = resolve_path(None);
    let line = format!("{} {}\n", utc_now_iso(), event_tag);
    let Ok(_guard) = SYNC.lock() else {
        return;
    };
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = fs::write(&path, b"");
        }
    }
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(line.as_bytes());
    }
}

/// Formats the current UTC time as an ISO-8601 `O`-style timestamp.
pub(crate) fn utc_now_iso() -> String {
    format_utc(SystemTime::now())
}

/// Formats a `SystemTime` as an ISO-8601 UTC timestamp with 7 fractional digits.
pub(crate) fn format_utc(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = duration.as_secs() as i64;
    let nanos = duration.subsec_nanos();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanos / 100
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_format_is_stable_and_fixed_width() {
        let time = UNIX_EPOCH + std::time::Duration::from_millis(1_700_000_000_123);
        let text = format_utc(time);
        assert_eq!(text.len(), 28);
        assert!(text.ends_with('Z'));
        assert_eq!(&text[4..5], "-");
        assert_eq!(&text[10..11], "T");
    }
}
