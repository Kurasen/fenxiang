use regex::{Regex, RegexBuilder};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn crates_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("crates")
}

fn is_excluded(path: &Path) -> bool {
    for component in path.components() {
        let s = component.as_os_str().to_string_lossy().to_lowercase();
        if s == "target" || s == "bin" || s == "obj" {
            return true;
        }
    }
    false
}

fn enumerate_source_files(root: &Path) -> Vec<PathBuf> {
    let mut results = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(it) => it,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if is_excluded(&path) {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else {
                let ext = path
                    .extension()
                    .map(|e| e.to_string_lossy().to_lowercase())
                    .unwrap_or_default();
                if ext == "rs" || ext == "toml" {
                    results.push(path);
                }
            }
        }
    }
    results.sort();
    results
}

/// Manual equivalent of the C# regex
/// `(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}(?![0-9A-Fa-f])`
/// because Rust's `regex` crate does not support look-around.
fn contains_colon_mac(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let is_hex = |c: char| c.is_ascii_hexdigit();
    let n = chars.len();
    let mut i = 0usize;
    while i + 17 <= n {
        let mut pattern_ok = true;
        for group in 0..6 {
            let start = i + group * 3;
            if !is_hex(chars[start]) || !is_hex(chars[start + 1]) {
                pattern_ok = false;
                break;
            }
            if group < 5 && chars[start + 2] != ':' {
                pattern_ok = false;
                break;
            }
        }
        if pattern_ok {
            let before_ok = i == 0 || !is_hex(chars[i - 1]);
            let after_ok = i + 17 >= n || !is_hex(chars[i + 17]);
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn build_patterns() -> (
    Regex,
    Regex,
    Regex,
    Regex,
    Regex,
    Vec<String>,
) {
    let extracted = RegexBuilder::new(&format!(
        "{}{}{}{}{}",
        "extracted", r"[\\/]+", "table3", r"\.", "key"
    ))
    .case_insensitive(true)
    .build()
    .unwrap();

    let static_research = RegexBuilder::new(&format!(
        "{}{}{}",
        "pc", "-advertisement", "-candidate"
    ))
    .case_insensitive(true)
    .build()
    .unwrap();

    let absolute_windows_user_path = RegexBuilder::new(&format!(
        "{}{}{}{}",
        "[A-Za-z]:", r"[\\/]+", "Users", r"[\\/]+"
    ))
    .case_insensitive(true)
    .build()
    .unwrap();

    let wfd_ssid = Regex::new(&format!("{}{}{}", "DIRECT-", "[0-9A-Fa-f]", "{6,}")).unwrap();

    let literal_auth3 = Regex::new(&format!(
        "{}{}{}{}",
        "Auth3", r"\s*=\s*", "[0-9A-Fa-f]", "{32,}"
    ))
    .unwrap();

    let private_key_markers = vec![
        format!("{}{}", "BEGIN ", "PRIVATE KEY"),
        format!("{}{}{}", "BEGIN ", "RSA ", "PRIVATE KEY"),
        format!("{}{}{}", "BEGIN ", "EC ", "PRIVATE KEY"),
        format!("{}{}{}", "BEGIN ", "OPENSSH ", "PRIVATE KEY"),
    ];

    (
        extracted,
        static_research,
        absolute_windows_user_path,
        wfd_ssid,
        literal_auth3,
        private_key_markers,
    )
}

#[test]
fn compliance_no_real_table3_key_path_or_hardware_digest() {
    let root = crates_root();
    let files = enumerate_source_files(&root);
    assert!(!files.is_empty(), "compliance scan must find Rust source files under crates/");

    let package_reference = format!("<{}{}>", "Package", "Reference");
    let (extracted_key_path, static_research_path, absolute_windows_user_path, wfd_ssid, literal_auth3, private_key_markers) =
        build_patterns();

    let mut violations: Vec<String> = Vec::new();

    for file in &files {
        let text = match fs::read_to_string(file) {
            Ok(t) => t,
            Err(e) => {
                violations.push(format!("{}: unreadable ({})", file.display(), e));
                continue;
            }
        };
        let relative = file.strip_prefix(&root).unwrap_or(file).display();
        let mut flag = |reason: &str| {
            violations.push(format!("{}: {}", relative, reason));
        };

        if text.to_lowercase().contains(&package_reference.to_lowercase()) {
            flag("contains a PackageReference element");
        }
        if extracted_key_path.is_match(&text) {
            flag("contains a static extracted table3.key research path");
        }
        if static_research_path.is_match(&text) {
            flag("contains a static BLE advertisement research path");
        }
        if absolute_windows_user_path.is_match(&text) {
            flag("contains an absolute Windows user path");
        }
        if contains_colon_mac(&text) {
            flag("contains a six-group colon MAC address literal");
        }
        if wfd_ssid.is_match(&text) {
            flag("contains a WFD DIRECT- SSID literal");
        }
        if literal_auth3.is_match(&text) {
            flag("contains a literal 16-byte Auth3 seed");
        }
        for marker in &private_key_markers {
            if text.contains(marker.as_str()) {
                flag("contains a private-key marker");
                break;
            }
        }
    }

    assert!(
        violations.is_empty(),
        "open-source compliance violations:\n  - {}",
        violations.join("\n  - ")
    );
    println!("        scanned {} source/config file(s) — clean", files.len());
}

#[test]
fn compliance_no_external_package_reference() {
    let root = crates_root();
    let project_files: Vec<PathBuf> = enumerate_source_files(&root)
        .into_iter()
        .filter(|p| {
            p.extension()
                .map(|e| e.to_string_lossy().eq_ignore_ascii_case("toml"))
                .unwrap_or(false)
        })
        .collect();
    let unique: BTreeSet<_> = project_files.iter().collect();
    assert!(
        unique.len() >= 2,
        "expected at least the workspace package manifests"
    );

    let package_reference = format!("<{}{}>", "Package", "Reference");
    let offenders: Vec<String> = project_files
        .iter()
        .filter(|p| {
            fs::read_to_string(p)
                .map(|t| t.to_lowercase().contains(&package_reference.to_lowercase()))
                .unwrap_or(false)
        })
        .map(|p| p.display().to_string())
        .collect();

    assert!(
        offenders.is_empty(),
        "zero-PackageReference policy violated in:\n  - {}",
        offenders.join("\n  - ")
    );
}
