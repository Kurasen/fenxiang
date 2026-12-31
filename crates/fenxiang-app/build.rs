use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_rc() -> Option<PathBuf> {
    if let Ok(value) = env::var("RC") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Some(path);
        }
    }

    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }

    // Fall back to the standard Windows SDK layout if rc.exe is not on PATH.
    let kits = Path::new("C:/Program Files (x86)/Windows Kits/10/bin");
    let mut versions: Vec<PathBuf> = match fs::read_dir(kits) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect(),
        Err(_) => return None,
    };
    versions.sort();
    for version in versions.into_iter().rev() {
        for arch in ["x64", "x86"] {
            let candidate = version.join(arch).join("rc.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(_) => return,
    };
    let manifest_path = manifest_dir.join("fenxiang.manifest");
    if !manifest_path.is_file() {
        return;
    }
    println!("cargo:rerun-if-changed={}", manifest_path.display());

    let icon_path = manifest_dir
        .join("..")
        .join("..")
        .join("Fenxiang.App")
        .join("Assets")
        .join("app.ico");
    let has_icon = icon_path.is_file();
    if has_icon {
        println!("cargo:rerun-if-changed={}", icon_path.display());
    }

    let Some(rc_exe) = find_rc() else {
        return;
    };
    let out_dir = match env::var("OUT_DIR") {
        Ok(value) => PathBuf::from(value),
        Err(_) => return,
    };

    let out_manifest = out_dir.join("fenxiang.manifest");
    if fs::copy(&manifest_path, &out_manifest).is_err() {
        return;
    }

    let rc_path = out_dir.join("fenxiang_icon.rc");
    let res_path = out_dir.join("fenxiang_icon.res");
    let mut rc_content = String::new();
    if has_icon {
        let escaped_icon = icon_path.display().to_string().replace('\\', "\\\\");
        rc_content.push_str(&format!("1 ICON \"{}\"\n", escaped_icon));
    }
    rc_content.push_str("1 24 \"fenxiang.manifest\"\n");
    if fs::write(&rc_path, rc_content.as_bytes()).is_err() {
        return;
    }

    let status = Command::new(&rc_exe)
        .current_dir(&out_dir)
        .arg("/nologo")
        .arg("/fo")
        .arg(&res_path)
        .arg(&rc_path)
        .status();
    match status {
        Ok(s) if s.success() && res_path.is_file() => {
            println!("cargo:rustc-link-arg-bins={}", res_path.display());
            // The manifest is embedded as resource 24; prevent the linker from
            // generating a second, conflicting manifest.
            println!("cargo:rustc-link-arg-bins=/MANIFEST:NO");
        }
        _ => {
            // Missing or incompatible resource compiler: skip resources only.
        }
    }
}
