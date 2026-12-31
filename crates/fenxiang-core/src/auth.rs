use crate::config::{move_overwrite, try_delete, SharedDataPaths};
use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use thiserror::Error;

pub const KEY_LENGTH: usize = 16;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("{0}")]
    Format(String),
    #[error("{0}")]
    Argument(String),
    #[error("{0}")]
    ArchiverNotFound(String),
    #[error("{0}")]
    Io(String),
}

impl From<std::io::Error> for AuthError {
    fn from(e: std::io::Error) -> Self {
        AuthError::Io(e.to_string())
    }
}

/// Immutable bundle of the four externally supplied key material blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthKeyBundle {
    pub auth3: Vec<u8>,
    pub seed1: Vec<u8>,
    pub seed2: Vec<u8>,
    pub base_key: Vec<u8>,
}

impl AuthKeyBundle {
    pub const KEY_LENGTH: usize = KEY_LENGTH;

    pub fn new(
        auth3: Vec<u8>,
        seed1: Vec<u8>,
        seed2: Vec<u8>,
        base_key: Vec<u8>,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            auth3: validate_block(auth3, "auth3")?,
            seed1: validate_block(seed1, "seed1")?,
            seed2: validate_block(seed2, "seed2")?,
            base_key: validate_block(base_key, "baseKey")?,
        })
    }
}

fn validate_block(value: Vec<u8>, parameter_name: &str) -> Result<Vec<u8>, AuthError> {
    if value.len() != KEY_LENGTH {
        return Err(AuthError::Argument(format!(
            "{} must contain exactly {} bytes",
            parameter_name, KEY_LENGTH
        )));
    }
    if value.iter().all(|&b| b == 0) {
        return Err(AuthError::Argument(format!(
            "{} must not be all zero",
            parameter_name
        )));
    }
    Ok(value)
}

const INVALID_KEY_FILE_MESSAGE: &str =
    "The external key file must contain a [Nearby] section with valid Auth3, Seed1, Seed2 and BaseKey values";
const INVALID_AUTH3_MESSAGE: &str =
    "Auth3 must be an outer hex string that decodes to a 32-character hex seed";

pub struct AuthKeyLoader;

impl AuthKeyLoader {
    pub const KEY_LENGTH: usize = KEY_LENGTH;

    pub fn load_key_bundle(path: &str) -> Result<AuthKeyBundle, AuthError> {
        if path.trim().is_empty() {
            return Err(AuthError::Argument("path must not be blank".to_string()));
        }
        let text = match fs::read(path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                let _ = e;
                return Err(AuthError::Format(INVALID_KEY_FILE_MESSAGE.to_string()));
            }
        };

        let auth3 = parse_auth3(read_ini_value(&text, "Nearby", "Auth3").as_deref())?;
        let seed1 = parse_seed(read_ini_value(&text, "Nearby", "Seed1").as_deref(), "Seed1")?;
        let seed2 = parse_seed(read_ini_value(&text, "Nearby", "Seed2").as_deref(), "Seed2")?;
        let base_key =
            parse_seed(read_ini_value(&text, "Nearby", "BaseKey").as_deref(), "BaseKey")?;

        AuthKeyBundle::new(auth3, seed1, seed2, base_key)
    }

    pub fn derive_stream(
        keys: &AuthKeyBundle,
        sender_key: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), AuthError> {
        if sender_key.len() != 8 && sender_key.len() != 16 {
            return Err(AuthError::Argument(
                "Sender key must contain 8 or 16 bytes".to_string(),
            ));
        }

        let mut mixed = [0u8; KEY_LENGTH];
        for i in 0..KEY_LENGTH {
            mixed[i] = keys.seed1[(i + 3) % 16] ^ keys.seed2[i];
        }

        let mut rotated = [0u8; KEY_LENGTH];
        rotated[..5].copy_from_slice(&mixed[11..16]);
        rotated[5..].copy_from_slice(&mixed[..11]);

        let mut root = [0u8; KEY_LENGTH];
        for i in 0..KEY_LENGTH {
            root[i] = rotated[i] ^ keys.auth3[i];
        }

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&root)
            .map_err(|e| AuthError::Argument(e.to_string()))?;
        mac.update(sender_key);
        let digest = mac.finalize().into_bytes();

        Ok((digest[..16].to_vec(), digest[16..32].to_vec()))
    }

    pub fn derive_stream_default(keys: &AuthKeyBundle) -> Result<(Vec<u8>, Vec<u8>), AuthError> {
        Self::derive_stream(keys, &keys.base_key)
    }

    pub fn transform_summary(mac6: &[u8], keys: &AuthKeyBundle) -> Result<Vec<u8>, AuthError> {
        if mac6.len() != 6 {
            return Err(AuthError::Argument(
                "Summary input must contain exactly six MAC bytes".to_string(),
            ));
        }

        let (key, iv) = Self::derive_stream_default(keys)?;
        let cipher = Aes128::new(GenericArray::from_slice(&key));
        let mut block = GenericArray::clone_from_slice(&iv);
        cipher.encrypt_block(&mut block);

        let mut summary = vec![0u8; 6];
        for i in 0..6 {
            summary[i] = mac6[i] ^ block[i];
        }
        Ok(summary)
    }

    pub fn import_key_file(
        source_path: &str,
        app_data_dir: Option<&str>,
    ) -> Result<String, AuthError> {
        if source_path.trim().is_empty() {
            return Err(AuthError::Argument(
                "sourcePath must not be blank".to_string(),
            ));
        }

        Self::load_key_bundle(source_path)?;

        let dir = match app_data_dir {
            Some(v) if !v.trim().is_empty() => v.to_string(),
            _ => Self::default_app_data_dir(),
        };
        let auth_dir = Path::new(&dir).join("auth");
        fs::create_dir_all(&auth_dir)?;
        let target = auth_dir.join("share.key");

        let source_full = absolute_path(Path::new(source_path));
        let target_full = absolute_path(&target);
        if source_full
            .to_string_lossy()
            .eq_ignore_ascii_case(&target_full.to_string_lossy())
        {
            return Ok(target_full.to_string_lossy().into_owned());
        }

        let target_str = target.to_string_lossy().into_owned();
        let temp = format!("{}.tmp-{}", target_str, random_hex_token(16));
        let result = (|| -> Result<(), AuthError> {
            fs::copy(source_path, &temp).map_err(|e| AuthError::Io(e.to_string()))?;
            move_overwrite(&temp, &target_str).map_err(|e| AuthError::Io(e.to_string()))?;
            Ok(())
        })();
        let _ = try_delete(&temp);
        result?;
        Ok(target_str)
    }

    pub fn default_app_data_dir() -> String {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
        Path::new(&local)
            .join("Fenxiang")
            .to_string_lossy()
            .into_owned()
    }

    pub(crate) fn parse_auth3_common(value: Option<&str>) -> Result<Vec<u8>, AuthError> {
        let value = match value {
            Some(v) => v,
            None => return Err(AuthError::Format(INVALID_AUTH3_MESSAGE.to_string())),
        };
        match decode_auth3(value) {
            Ok(seed) => Ok(seed),
            Err(_) => Err(AuthError::Format(INVALID_AUTH3_MESSAGE.to_string())),
        }
    }
}

fn parse_auth3(value: Option<&str>) -> Result<Vec<u8>, AuthError> {
    AuthKeyLoader::parse_auth3_common(value)
}

pub(crate) fn decode_auth3(value: &str) -> Result<Vec<u8>, String> {
    let outer = hex_decode(value)?;
    let ascii: String = outer
        .iter()
        .map(|&b| if b <= 0x7f { b as char } else { '?' })
        .collect();
    hex_decode(&ascii)
}

fn parse_seed(value: Option<&str>, name: &str) -> Result<Vec<u8>, AuthError> {
    let value = match value {
        Some(v) => v,
        None => {
            return Err(AuthError::Format(format!(
                "Missing required [{}] value in the external key file",
                name
            )))
        }
    };
    let seed = match hex_decode(value) {
        Ok(v) => v,
        Err(_e) => {
            return Err(AuthError::Format(format!(
                "[{}] must be a 32-character hexadecimal value",
                name
            )))
        }
    };
    if seed.len() != KEY_LENGTH {
        return Err(AuthError::Format(format!(
            "[{}] must decode to exactly {} bytes",
            name, KEY_LENGTH
        )));
    }
    Ok(seed)
}

pub(crate) fn read_ini_value(text: &str, section: &str, key: &str) -> Option<String> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut current_section: Option<String> = None;
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        let first = line.chars().next().unwrap();
        if first == '#' || first == ';' {
            continue;
        }
        if first == '[' && line.ends_with(']') && line.len() >= 2 {
            let inner = &line[1..line.len() - 1];
            current_section = Some(inner.trim().to_string());
            continue;
        }
        if current_section.as_deref() != Some(section) {
            continue;
        }
        let delimiter = line.find(|c| c == '=' || c == ':');
        let idx = match delimiter {
            Some(i) if i > 0 => i,
            _ => continue,
        };
        let name = line[..idx].trim();
        if !name.eq_ignore_ascii_case(key) {
            continue;
        }
        return Some(line[idx + 1..].trim().to_string());
    }
    None
}

pub(crate) fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err("hex string has an odd number of characters".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_val(bytes[i]).ok_or_else(|| "invalid hex character".to_string())?;
        let lo = hex_val(bytes[i + 1]).ok_or_else(|| "invalid hex character".to_string())?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn base64_decode_with_padding(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if i < 2 {
                    return Err("invalid base64 padding".to_string());
                }
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err("invalid base64 padding".to_string());
                }
                vals[i] = base64_val(b).ok_or_else(|| "invalid base64 character".to_string())?;
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn random_hex_token(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    let mut s = String::with_capacity(bytes * 2);
    for b in &buf {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn absolute_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

// ---------------------------------------------------------------------------
// LocalKeyExtractor
// ---------------------------------------------------------------------------

const COMPANION_COMPONENT_STEM: &str = "Nearby";

#[derive(Debug, Clone)]
struct SectionInfo {
    name: String,
    virtual_address: u32,
    #[allow(dead_code)]
    virtual_size: u32,
    pointer_to_raw_data: u32,
    size_of_raw_data: u32,
}

pub struct LocalKeyExtractor;

impl LocalKeyExtractor {
    pub fn extract_derivation_from_pe64(
        pe_bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), AuthError> {
        let sections = parse_sections(pe_bytes)?;
        let text = find_section(&sections, ".text")?;
        let rdata = find_section(&sections, ".rdata")?;
        let data = find_section(&sections, ".data")?;

        let base_key = extract_base_key(pe_bytes, &rdata)?;
        let candidates = extract_seed_candidates(pe_bytes, &data)?;
        let (seed1, seed2) = order_seeds(pe_bytes, &text, &candidates)?;
        Ok((seed1, seed2, base_key))
    }

    pub fn extract_from_files(key_file_path: &str, nearby_dll_path: &str) -> Result<AuthKeyBundle, AuthError> {
        if key_file_path.trim().is_empty() {
            return Err(AuthError::Argument(
                "keyFilePath must not be blank".to_string(),
            ));
        }
        if nearby_dll_path.trim().is_empty() {
            return Err(AuthError::Argument(
                "nearbyDllPath must not be blank".to_string(),
            ));
        }

        let text = match fs::read(key_file_path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(_e) => {
                return Err(AuthError::Format("Cannot read the key file.".to_string()))
            }
        };

        let auth3 = parse_extract_auth3(&text)?;
        let pe = fs::read(nearby_dll_path).map_err(|e| AuthError::Io(e.to_string()))?;
        let (seed1, seed2, base_key) = Self::extract_derivation_from_pe64(&pe)?;
        AuthKeyBundle::new(auth3, seed1, seed2, base_key)
    }

    pub fn extract_from_directory(directory_path: &str) -> Result<AuthKeyBundle, AuthError> {
        if directory_path.trim().is_empty() {
            return Err(AuthError::Argument(
                "directoryPath must not be blank".to_string(),
            ));
        }
        if !Path::new(directory_path).is_dir() {
            return Err(AuthError::Format(
                "The selected directory does not exist.".to_string(),
            ));
        }

        let files = enumerate_files_bounded(Path::new(directory_path), 4);

        let mut components: Vec<String> = files
            .iter()
            .filter(|path| {
                let p = Path::new(path);
                p.extension()
                    .map(|e| e.to_string_lossy().eq_ignore_ascii_case("dll"))
                    .unwrap_or(false)
                    && p.file_stem()
                        .map(|s| s.to_string_lossy().eq_ignore_ascii_case(COMPANION_COMPONENT_STEM))
                        .unwrap_or(false)
            })
            .cloned()
            .collect();
        components.sort_by_key(|p| p.to_lowercase());

        if components.is_empty() {
            return Err(AuthError::Format(format!(
                "No companion native component ({}.dll) found in the directory.",
                COMPANION_COMPONENT_STEM
            )));
        }

        let mut key_files: Vec<String> = files
            .iter()
            .filter(|path| {
                Path::new(path)
                    .extension()
                    .map(|e| e.to_string_lossy().eq_ignore_ascii_case("key"))
                    .unwrap_or(false)
            })
            .filter(|path| is_parseable_key_file(path))
            .cloned()
            .collect();
        key_files.sort_by_key(|p| p.to_lowercase());

        if key_files.is_empty() {
            return Err(AuthError::Format(
                "No .key file with a parseable [Nearby] Auth3 value found in the directory."
                    .to_string(),
            ));
        }

        let mut last_error: Option<String> = None;
        for component in &components {
            for key_file in &key_files {
                match Self::extract_from_files(key_file, component) {
                    Ok(bundle) => return Ok(bundle),
                    Err(AuthError::Format(msg)) => last_error = Some(msg),
                    Err(_) => {}
                }
            }
        }

        let _ = last_error;
        Err(AuthError::Format(
            "Could not extract a key bundle from the selected directory.".to_string(),
        ))
    }

    pub fn write_key_bundle_file(
        bundle: &AuthKeyBundle,
        app_data_dir: Option<&str>,
    ) -> Result<String, AuthError> {
        let directory = match app_data_dir {
            Some(v) if !v.trim().is_empty() => v.to_string(),
            _ => SharedDataPaths::default_program_data_dir(),
        };
        let auth_dir = Path::new(&directory).join("auth");
        fs::create_dir_all(&auth_dir)?;
        let target = auth_dir.join("share.key");
        let target_str = target.to_string_lossy().into_owned();

        let inner_hex = hex_upper(&bundle.auth3);
        let outer_hex = hex_upper(inner_hex.as_bytes());
        let mut content = String::new();
        content.push_str("[Nearby]\r\n");
        content.push_str("Auth3=");
        content.push_str(&outer_hex);
        content.push_str("\r\n");
        content.push_str("Seed1=");
        content.push_str(&hex_upper(&bundle.seed1));
        content.push_str("\r\n");
        content.push_str("Seed2=");
        content.push_str(&hex_upper(&bundle.seed2));
        content.push_str("\r\n");
        content.push_str("BaseKey=");
        content.push_str(&hex_upper(&bundle.base_key));
        content.push_str("\r\n");

        let temp = format!("{}.tmp-{}", target_str, random_hex_token(16));
        let result = (|| -> Result<(), AuthError> {
            fs::write(&temp, content.as_bytes())?;
            move_overwrite(&temp, &target_str)?;
            Ok(())
        })();
        let _ = try_delete(&temp);
        result?;

        let _ = AuthKeyLoader::load_key_bundle(&target_str)?;
        Ok(absolute_path(&target).to_string_lossy().into_owned())
    }

    pub fn import_from_directory(
        directory_path: &str,
        app_data_dir: Option<&str>,
    ) -> Result<String, AuthError> {
        let bundle = Self::extract_from_directory(directory_path)?;
        Self::write_key_bundle_file(&bundle, app_data_dir)
    }

    pub fn import_from_archive_or_installer(
        archive_path: &str,
        app_data_dir: Option<&str>,
    ) -> Result<String, AuthError> {
        if archive_path.trim().is_empty() {
            return Err(AuthError::Argument(
                "archivePath must not be blank".to_string(),
            ));
        }
        if !Path::new(archive_path).is_file() {
            return Err(AuthError::Format("所选安装包或压缩包不存在。".to_string()));
        }

        let ext = Path::new(archive_path)
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        let temp_dir = std::env::temp_dir().join(format!(
            "fenxiang-extract-{}",
            random_hex_token(16)
        ));
        fs::create_dir_all(&temp_dir)?;

        let result = (|| -> Result<String, AuthError> {
            if ext.eq_ignore_ascii_case(".zip") {
                extract_zip_archive(Path::new(archive_path), &temp_dir)?;
            } else {
                extract_with_installed_archiver(archive_path, &temp_dir, &ext)?;
            }
            Self::import_from_directory(&temp_dir.to_string_lossy(), app_data_dir)
        })();
        let _ = fs::remove_dir_all(&temp_dir);
        result
    }

    /// Attempts to install 7-Zip silently using winget.
    pub fn try_install_seven_zip_via_winget() -> (bool, String) {
        let winget = match find_executable("winget.exe", &[]) {
            Some(p) => p,
            None => {
                return (
                    false,
                    "当前系统未安装 winget，请前往 7-zip.org 手动下载安装 7-Zip。".to_string(),
                )
            }
        };

        let mut child = match Command::new(&winget)
            .arg("install")
            .arg("-e")
            .arg("--id")
            .arg("7zip.7zip")
            .arg("--accept-package-agreements")
            .arg("--accept-source-agreements")
            .arg("--silent")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return (false, "无法启动 winget 进程。".to_string()),
        };

        let exit_status = match wait_with_timeout(&mut child, Duration::from_secs(180)) {
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return (
                    false,
                    "winget 安装 7-Zip 超时，请检查网络或手动安装 7-Zip。".to_string(),
                );
            }
            Some(status) => status,
        };

        let known = seven_zip_known_paths();
        if find_executable("7z.exe", &known).is_some() {
            return (true, "7-Zip 安装完成。".to_string());
        }

        let exit_code = exit_status.code().unwrap_or(-1);
        (
            false,
            format!(
                "winget 退出码 {}，未检测到 7z.exe，请手动安装 7-Zip。",
                exit_code
            ),
        )
    }
}

fn parse_extract_auth3(text: &str) -> Result<Vec<u8>, AuthError> {
    let value = match read_ini_value(text, "Nearby", "Auth3") {
        Some(v) => v,
        None => {
            return Err(AuthError::Format(
                "The key file is missing a [Nearby] Auth3 value.".to_string(),
            ))
        }
    };
    let seed = match decode_auth3(value.trim()) {
        Ok(v) => v,
        Err(_) => {
            return Err(AuthError::Format(
                "Auth3 must be an outer hex string that decodes to a hex seed.".to_string(),
            ))
        }
    };
    if seed.len() != KEY_LENGTH {
        return Err(AuthError::Format(format!(
            "Auth3 must decode to exactly {} bytes.",
            KEY_LENGTH
        )));
    }
    if seed.iter().all(|&b| b == 0) {
        return Err(AuthError::Format("Auth3 must not be all zero.".to_string()));
    }
    Ok(seed)
}

fn is_parseable_key_file(path: &str) -> bool {
    match fs::read(path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            read_ini_value(&text, "Nearby", "Auth3").is_some()
        }
        Err(_) => false,
    }
}

fn extract_zip_archive(archive_path: &Path, temp_dir: &Path) -> Result<(), AuthError> {
    let file = fs::File::open(archive_path).map_err(|e| AuthError::Io(e.to_string()))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| AuthError::Format(format!("zip: {}", e)))?;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| AuthError::Format(format!("zip: {}", e)))?;
        let name = entry.name().to_string();
        let out_path = match entry.enclosed_name() {
            Some(p) => temp_dir.join(p),
            None => continue,
        };
        if name.ends_with('/') || entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = fs::File::create(&out_path)?;
            std::io::copy(&mut entry, &mut out)?;
            let _ = out.flush();
        }
    }
    Ok(())
}

fn extract_with_installed_archiver(
    archive_path: &str,
    temp_dir: &Path,
    ext: &str,
) -> Result<(), AuthError> {
    let component_pattern = "*Nearby.dll";
    let temp = temp_dir.to_string_lossy();

    // 1) 7-Zip
    let seven_zip = find_executable("7z.exe", &seven_zip_known_paths());
    if let Some(seven_zip) = seven_zip {
        if run_archiver(
            &seven_zip,
            &[
                "e",
                "-y",
                "-r",
                &format!("\"-o{}\"", temp),
                &format!("\"{}\"", archive_path),
                "*.key",
                component_pattern,
            ],
        ) {
            return Ok(());
        }
        if run_archiver(
            &seven_zip,
            &[
                "x",
                "-y",
                &format!("\"-o{}\"", temp),
                &format!("\"{}\"", archive_path),
            ],
        ) {
            return Ok(());
        }
    }

    // 2) Bandizip CLI
    let program_files = std::env::var("ProgramFiles").unwrap_or_default();
    let bandizip = find_executable(
        "bz.exe",
        &[Path::new(&program_files)
            .join("Bandizip")
            .join("bz.exe")
            .to_string_lossy()
            .into_owned()],
    );
    if let Some(bandizip) = bandizip {
        if run_archiver(
            &bandizip,
            &[
                "x",
                "-y",
                &format!("\"-o:{}\"", temp),
                &format!("\"{}\"", archive_path),
            ],
        ) {
            return Ok(());
        }
    }

    // 3) WinRAR
    let winrar = find_executable("WinRAR.exe", &winrar_known_paths());
    if let Some(winrar) = winrar {
        if run_archiver(
            &winrar,
            &[
                "e",
                "-y",
                &format!("\"{}\"", archive_path),
                "*.key",
                component_pattern,
                &format!("\"{}\\", temp),
            ],
        ) {
            return Ok(());
        }
    }

    // 4) Windows 11 built-in tar.exe for .7z
    if ext.eq_ignore_ascii_case(".7z") {
        let tar = system_directory().join("tar.exe");
        if tar.is_file()
            && run_archiver(
                &tar.to_string_lossy(),
                &[
                    "-xf",
                    &format!("\"{}\"", archive_path),
                    "-C",
                    &format!("\"{}\"", temp),
                ],
            )
        {
            return Ok(());
        }
    }

    Err(AuthError::ArchiverNotFound(
        "未检测到 7-Zip 等解压工具，请先安装 7-Zip 后再拖入安装包，或手动解压后直接将文件夹拖入本窗口。"
            .to_string(),
    ))
}

fn seven_zip_known_paths() -> Vec<String> {
    let program_files = std::env::var("ProgramFiles").unwrap_or_default();
    let program_files_x86 = std::env::var("ProgramFiles(x86)").unwrap_or_default();
    vec![
        Path::new(&program_files)
            .join("7-Zip")
            .join("7z.exe")
            .to_string_lossy()
            .into_owned(),
        Path::new(&program_files_x86)
            .join("7-Zip")
            .join("7z.exe")
            .to_string_lossy()
            .into_owned(),
    ]
}

fn winrar_known_paths() -> Vec<String> {
    let program_files = std::env::var("ProgramFiles").unwrap_or_default();
    let program_files_x86 = std::env::var("ProgramFiles(x86)").unwrap_or_default();
    vec![
        Path::new(&program_files)
            .join("WinRAR")
            .join("WinRAR.exe")
            .to_string_lossy()
            .into_owned(),
        Path::new(&program_files_x86)
            .join("WinRAR")
            .join("WinRAR.exe")
            .to_string_lossy()
            .into_owned(),
    ]
}

fn system_directory() -> PathBuf {
    if let Ok(system_root) = std::env::var("SystemRoot") {
        Path::new(&system_root).join("System32")
    } else {
        PathBuf::from("C:\\Windows\\System32")
    }
}

fn find_executable(file_name: &str, known_paths: &[String]) -> Option<String> {
    for candidate in known_paths {
        if !candidate.trim().is_empty() && Path::new(candidate).is_file() {
            return Some(candidate.clone());
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        if !path_env.trim().is_empty() {
            for dir in path_env.split(';') {
                if dir.trim().is_empty() {
                    continue;
                }
                let full = Path::new(dir.trim()).join(file_name);
                if full.is_file() {
                    return Some(full.to_string_lossy().into_owned());
                }
            }
        }
    }
    None
}

fn run_archiver(exe_path: &str, args: &[&str]) -> bool {
    let mut child = match Command::new(exe_path)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    match wait_with_timeout(&mut child, Duration::from_secs(120)) {
        None => {
            let _ = child.kill();
            let _ = child.wait();
            false
        }
        Some(status) => status.success(),
    }
}

fn wait_with_timeout(child: &mut std::process::Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
}

fn parse_sections(pe: &[u8]) -> Result<Vec<SectionInfo>, AuthError> {
    if pe.len() < 0x40 || pe[0] != b'M' || pe[1] != b'Z' {
        return Err(AuthError::Format(
            "Not a PE image (missing MZ header).".to_string(),
        ));
    }

    let pe_offset = i32::from_le_bytes([pe[0x3C], pe[0x3D], pe[0x3E], pe[0x3F]]);
    if pe_offset < 0 || (pe_offset as usize) + 4 + 20 > pe.len() {
        return Err(AuthError::Format("Invalid PE header offset.".to_string()));
    }
    let pe_offset = pe_offset as usize;

    if pe[pe_offset] != b'P'
        || pe[pe_offset + 1] != b'E'
        || pe[pe_offset + 2] != 0
        || pe[pe_offset + 3] != 0
    {
        return Err(AuthError::Format(
            "Not a PE image (missing PE signature).".to_string(),
        ));
    }

    let coff_offset = pe_offset + 4;
    let number_of_sections =
        u16::from_le_bytes([pe[coff_offset + 2], pe[coff_offset + 3]]) as usize;
    let size_of_optional_header =
        u16::from_le_bytes([pe[coff_offset + 16], pe[coff_offset + 17]]) as usize;

    let optional_offset = coff_offset + 20;
    if optional_offset + 2 > pe.len() {
        return Err(AuthError::Format("Truncated optional header.".to_string()));
    }
    let magic = u16::from_le_bytes([pe[optional_offset], pe[optional_offset + 1]]);
    if magic != 0x20B {
        return Err(AuthError::Format(
            "Not a PE32+ (PE64) image.".to_string(),
        ));
    }

    let section_table_offset = optional_offset + size_of_optional_header;
    if number_of_sections == 0 {
        return Err(AuthError::Format("PE image has no sections.".to_string()));
    }

    let mut sections = Vec::with_capacity(number_of_sections);
    for index in 0..number_of_sections {
        let offset = section_table_offset + index * 40;
        if offset + 40 > pe.len() {
            return Err(AuthError::Format("Truncated section table.".to_string()));
        }
        let name_bytes = &pe[offset..offset + 8];
        let length = name_bytes.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_bytes[..length]).into_owned();
        let virtual_size =
            u32::from_le_bytes([pe[offset + 8], pe[offset + 9], pe[offset + 10], pe[offset + 11]]);
        let virtual_address = u32::from_le_bytes([
            pe[offset + 12],
            pe[offset + 13],
            pe[offset + 14],
            pe[offset + 15],
        ]);
        let size_of_raw_data = u32::from_le_bytes([
            pe[offset + 16],
            pe[offset + 17],
            pe[offset + 18],
            pe[offset + 19],
        ]);
        let pointer_to_raw_data = u32::from_le_bytes([
            pe[offset + 20],
            pe[offset + 21],
            pe[offset + 22],
            pe[offset + 23],
        ]);
        sections.push(SectionInfo {
            name,
            virtual_address,
            virtual_size,
            pointer_to_raw_data,
            size_of_raw_data,
        });
    }
    Ok(sections)
}

fn find_section(sections: &[SectionInfo], name: &str) -> Result<SectionInfo, AuthError> {
    for section in sections {
        if section.name == name {
            return Ok(section.clone());
        }
    }
    Err(AuthError::Format(format!(
        "Required PE section {} not found.",
        name
    )))
}

fn try_get_raw_data<'a>(section: &SectionInfo, pe: &'a [u8]) -> Option<&'a [u8]> {
    if section.size_of_raw_data == 0 || section.pointer_to_raw_data as usize >= pe.len() {
        return None;
    }
    let start = section.pointer_to_raw_data as usize;
    let end = ((section.pointer_to_raw_data as u64) + (section.size_of_raw_data as u64))
        .min(pe.len() as u64) as usize;
    if end <= start {
        return None;
    }
    Some(&pe[start..end])
}

fn is_base64_char(value: u8) -> bool {
    value.is_ascii_uppercase()
        || value.is_ascii_lowercase()
        || value.is_ascii_digit()
        || value == b'+'
        || value == b'/'
}

fn extract_base_key(pe: &[u8], rdata: &SectionInfo) -> Result<Vec<u8>, AuthError> {
    let raw = match try_get_raw_data(rdata, pe) {
        Some(r) => r,
        None => {
            return Err(AuthError::Format(
                "The .rdata section has no raw data.".to_string(),
            ))
        }
    };

    let mut hits: Vec<Vec<u8>> = Vec::new();
    let mut index = 0usize;
    while index + 24 <= raw.len() {
        if index != 0 && raw[index - 1] != 0 {
            index += 1;
            continue;
        }
        let after = index + 24;
        if after >= raw.len() || raw[after] != 0 {
            index += 1;
            continue;
        }
        let mut is_base64 = true;
        for offset in 0..22 {
            if !is_base64_char(raw[index + offset]) {
                is_base64 = false;
                break;
            }
        }
        if !is_base64 {
            index += 1;
            continue;
        }
        if raw[index + 22] != b'=' || raw[index + 23] != b'=' {
            index += 1;
            continue;
        }
        let candidate = String::from_utf8_lossy(&raw[index..index + 24]).into_owned();
        let decoded = match base64_decode_with_padding(&candidate) {
            Ok(d) => d,
            Err(_) => {
                index += 1;
                continue;
            }
        };
        if decoded.len() != KEY_LENGTH || decoded.iter().all(|&b| b == 0) {
            index += 1;
            continue;
        }
        hits.push(decoded);
        index += 23;
        index += 1;
    }

    if hits.len() != 1 {
        return Err(AuthError::Format(format!(
            "Expected exactly one Base64 BaseKey literal in .rdata, found {}.",
            hits.len()
        )));
    }
    Ok(hits.remove(0))
}

fn extract_seed_candidates(
    pe: &[u8],
    data: &SectionInfo,
) -> Result<Vec<(u32, Vec<u8>)>, AuthError> {
    let raw = match try_get_raw_data(data, pe) {
        Some(r) => r,
        None => {
            return Err(AuthError::Format(
                "The .data section has no raw data.".to_string(),
            ))
        }
    };

    let mut candidates: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut index = 0usize;
    while index + 32 <= raw.len() {
        if index != 0 && raw[index - 1] != 0 {
            index += 1;
            continue;
        }
        let after = index + 32;
        if after >= raw.len() || raw[after] != 0 {
            index += 1;
            continue;
        }
        let mut is_hex = true;
        for offset in 0..32 {
            let value = raw[index + offset];
            if !((b'0'..=b'9').contains(&value) || (b'A'..=b'F').contains(&value)) {
                is_hex = false;
                break;
            }
        }
        if !is_hex {
            index += 1;
            continue;
        }
        let s = String::from_utf8_lossy(&raw[index..index + 32]).into_owned();
        let bytes = hex_decode(&s)
            .map_err(|e| AuthError::Format(e))?;
        let rva = data.virtual_address.wrapping_add(index as u32);
        candidates.push((rva, bytes));
        index += 31;
        index += 1;
    }
    Ok(candidates)
}

fn order_seeds(
    pe: &[u8],
    text: &SectionInfo,
    candidates: &[(u32, Vec<u8>)],
) -> Result<(Vec<u8>, Vec<u8>), AuthError> {
    if candidates.len() < 2 {
        return Err(AuthError::Format(
            "Fewer than two 32-character seed candidates were found in .data.".to_string(),
        ));
    }
    let raw = match try_get_raw_data(text, pe) {
        Some(r) => r,
        None => {
            return Err(AuthError::Format(
                "The .text section has no raw data.".to_string(),
            ))
        }
    };

    let mut position_by_candidate: std::collections::HashMap<usize, usize> =
        std::collections::HashMap::new();
    let mut index = 0usize;
    while index + 7 <= raw.len() {
        if raw[index] != 0x0F || raw[index + 1] != 0x10 || raw[index + 2] != 0x05 {
            index += 1;
            continue;
        }
        let disp = i32::from_le_bytes([
            raw[index + 3],
            raw[index + 4],
            raw[index + 5],
            raw[index + 6],
        ]);
        let instruction_rva = text.virtual_address.wrapping_add(index as u32);
        let target = instruction_rva as i64 + 7 + disp as i64;
        if target < 0 || target > u32::MAX as i64 {
            index += 1;
            continue;
        }
        let target_rva = target as u32;
        for (candidate_index, (rva, _)) in candidates.iter().enumerate() {
            if *rva != target_rva {
                continue;
            }
            let existing = position_by_candidate.get(&candidate_index).copied();
            if existing.is_none() || index < existing.unwrap() {
                position_by_candidate.insert(candidate_index, index);
            }
            break;
        }
        index += 1;
    }

    let mut ordered: Vec<(usize, usize)> = position_by_candidate.into_iter().collect();
    ordered.sort_by_key(|(_, pos)| *pos);

    for i in 1..ordered.len() {
        let first = ordered[i - 1];
        let second = ordered[i];
        if second.1 > first.1 && second.1 - first.1 <= 256 && first.0 != second.0 {
            return Ok((
                candidates[first.0].1.clone(),
                candidates[second.0].1.clone(),
            ));
        }
    }

    Err(AuthError::Format(
        "Could not determine the Seed1/Seed2 load order from the .text section.".to_string(),
    ))
}

fn enumerate_files_bounded(root: &Path, max_depth: usize) -> Vec<String> {
    let mut results = Vec::new();
    let full_root = absolute_path(root);
    recurse_dir(&full_root, 0, max_depth, &mut results);
    results
}

fn recurse_dir(dir: &Path, depth: usize, max_depth: usize, results: &mut Vec<String>) {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(_) => return,
    };
    let mut subdirectories: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if is_reparse_point_meta(&meta) {
            continue;
        }
        if meta.is_dir() {
            if depth < max_depth {
                subdirectories.push(path);
            }
        } else {
            results.push(path.to_string_lossy().into_owned());
        }
    }
    for sub in subdirectories {
        recurse_dir(&sub, depth + 1, max_depth, results);
    }
}

fn is_reparse_point_meta(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}
