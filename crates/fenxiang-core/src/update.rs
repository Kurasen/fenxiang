use crate::config::{move_overwrite, try_delete};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;
use thiserror::Error;

pub const DEFAULT_LATEST_RELEASE_API_URL: &str =
    "https://api.github.com/repos/ahuaiab/fenxiang/releases/latest";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishVariant {
    Fdd,
    Standalone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Version {
    pub major: i32,
    pub minor: i32,
    pub build: i32,
}

impl Version {
    pub fn new(major: i32, minor: i32, build: i32) -> Self {
        Self {
            major,
            minor,
            build: build.max(0),
        }
    }

    pub fn normalize(version: &Version) -> Version {
        Version::new(version.major, version.minor, version.build)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.build)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseUpdateInfo {
    pub version: Version,
    pub tag_name: String,
    pub release_name: String,
    pub release_notes: String,
    pub html_url: String,
    pub asset_name: String,
    pub asset_download_url: String,
    pub checksums_download_url: Option<String>,
    pub asset_size_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub has_update: bool,
    pub current_version: Version,
    pub latest: Option<ReleaseUpdateInfo>,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateDownloadProgress {
    pub bytes_received: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UpdateTransportError {
    #[error("timeout")]
    Timeout,
    #[error("network: {0}")]
    Network(String),
    #[error("http status {0}")]
    Status(u16),
    #[error("other: {0}")]
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseData {
    pub bytes: Vec<u8>,
    pub content_length: Option<u64>,
}

/// Injectable network access for update checks and downloads.
pub trait ReleaseHttpClient {
    fn get(
        &self,
        url: &str,
        user_agent: Option<&str>,
        accept: Option<&str>,
    ) -> Result<HttpResponseData, UpdateTransportError>;
}

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("{0}")]
    InvalidData(String),
    #[error("transport: {0}")]
    Transport(UpdateTransportError),
    #[error("io: {0}")]
    Io(String),
}

impl From<std::io::Error> for UpdateError {
    fn from(e: std::io::Error) -> Self {
        UpdateError::Io(e.to_string())
    }
}

pub struct ReleaseUpdateClient;

impl ReleaseUpdateClient {
    pub fn try_parse_semver(raw: Option<&str>) -> Option<Version> {
        let raw = raw?;
        let mut span = raw.trim();
        if span.starts_with('v') || span.starts_with('V') {
            span = &span[1..];
        }

        let plus = span.find('+');
        let minus = span.find('-');
        let mut cut: Option<usize> = None;
        if let Some(p) = plus {
            cut = Some(p);
        }
        if let Some(m) = minus {
            if match cut {
                None => true,
                Some(c) => m < c,
            } {
                cut = Some(m);
            }
        }
        if let Some(c) = cut {
            span = &span[..c];
        }

        parse_version(span)
    }

    pub fn is_trusted_download_url(url: Option<&str>) -> bool {
        let url = match url {
            Some(u) => u,
            None => return false,
        };
        let scheme_sep = match url.find("://") {
            Some(i) => i,
            None => return false,
        };
        let scheme = &url[..scheme_sep];
        if !scheme.eq_ignore_ascii_case("https") {
            return false;
        }
        let rest = &url[scheme_sep + 3..];
        if rest.is_empty() {
            return false;
        }
        let authority_end = rest
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return false;
        }
        let host_port = match authority.rfind('@') {
            Some(i) => &authority[i + 1..],
            None => authority,
        };
        let host = if host_port.starts_with('[') {
            match host_port.find(']') {
                Some(i) => &host_port[1..i],
                None => return false,
            }
        } else {
            match host_port.find(':') {
                Some(i) => &host_port[..i],
                None => host_port,
            }
        };
        if host.is_empty() {
            return false;
        }
        let path_section = &rest[authority_end..];
        let path_end = path_section
            .find(|c| c == '?' || c == '#')
            .unwrap_or(path_section.len());
        let path = if path_end == 0 {
            "/"
        } else {
            &path_section[..path_end]
        };

        if host.eq_ignore_ascii_case("github.com") {
            return path.to_lowercase().starts_with("/ahuaiab/fenxiang/");
        }
        host.eq_ignore_ascii_case("objects.githubusercontent.com")
            || host.eq_ignore_ascii_case("release-assets.githubusercontent.com")
            || host.eq_ignore_ascii_case("github-releases.githubusercontent.com")
    }

    pub fn parse_latest_release_json(
        json: &str,
        preferred_variant: PublishVariant,
    ) -> Option<ReleaseUpdateInfo> {
        let root: Value = serde_json::from_str(json).ok()?;
        let obj = root.as_object()?;

        if obj.get("draft").and_then(|v| v.as_bool()) == Some(true) {
            return None;
        }
        if obj.get("prerelease").and_then(|v| v.as_bool()) == Some(true) {
            return None;
        }

        let tag_name = obj.get("tag_name").and_then(|v| v.as_str())?;
        let version = Self::try_parse_semver(Some(tag_name))?;

        let mut release_name = tag_name.to_string();
        if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
            if !name.is_empty() {
                release_name = name.to_string();
            }
        }

        let body = obj
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let html_url = obj
            .get("html_url")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let mut checksums_url: Option<String> = None;
        let mut preferred: Option<ReleaseUpdateInfo> = None;
        let mut fallback: Option<ReleaseUpdateInfo> = None;

        if let Some(assets) = obj.get("assets").and_then(|v| v.as_array()) {
            for asset in assets {
                let asset_obj = match asset.as_object() {
                    Some(o) => o,
                    None => continue,
                };
                let asset_name = match asset_obj.get("name").and_then(|v| v.as_str()) {
                    Some(s) if !s.is_empty() => s,
                    _ => continue,
                };
                let asset_url = match asset_obj
                    .get("browser_download_url")
                    .and_then(|v| v.as_str())
                {
                    Some(s) if !s.is_empty() => s,
                    _ => continue,
                };

                if asset_name.eq_ignore_ascii_case("SHA256SUMS.txt") {
                    checksums_url = Some(asset_url.to_string());
                }

                let is_preferred = match preferred_variant {
                    PublishVariant::Fdd => asset_name
                        .to_lowercase()
                        .ends_with("-win-x64-fdd.exe"),
                    PublishVariant::Standalone => asset_name
                        .to_lowercase()
                        .ends_with("-win-x64-standalone.exe"),
                };

                let make_info = || ReleaseUpdateInfo {
                    version,
                    tag_name: tag_name.to_string(),
                    release_name: release_name.clone(),
                    release_notes: body.clone(),
                    html_url: html_url.clone(),
                    asset_name: asset_name.to_string(),
                    asset_download_url: asset_url.to_string(),
                    checksums_download_url: None,
                    asset_size_bytes: 0,
                };

                if is_preferred && preferred.is_none() {
                    preferred = Some(make_info());
                } else if fallback.is_none()
                    && asset_name.to_lowercase().ends_with(".exe")
                {
                    fallback = Some(make_info());
                }
            }
        }

        let chosen = match preferred.or(fallback) {
            Some(c) => c,
            None => return None,
        };

        if !Self::is_trusted_download_url(Some(&chosen.asset_download_url)) {
            return None;
        }
        if let Some(checksums) = &checksums_url {
            if !Self::is_trusted_download_url(Some(checksums)) {
                return None;
            }
        }

        Some(ReleaseUpdateInfo {
            version,
            tag_name: chosen.tag_name,
            release_name: chosen.release_name,
            release_notes: chosen.release_notes,
            html_url: chosen.html_url,
            asset_name: chosen.asset_name,
            asset_download_url: chosen.asset_download_url,
            checksums_download_url: checksums_url,
            asset_size_bytes: 0,
        })
    }

    pub fn try_find_expected_sha256(
        checksums_text: &str,
        asset_name: &str,
    ) -> Option<String> {
        let target = file_name_of(asset_name);
        for raw_line in checksums_text.split('\n') {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let chars: Vec<char> = line.chars().collect();
            let mut hash_start = 0usize;
            while hash_start < chars.len() && chars[hash_start].is_whitespace() {
                hash_start += 1;
            }
            let mut hash_end = hash_start;
            while hash_end < chars.len() && !chars[hash_end].is_whitespace() {
                hash_end += 1;
            }
            let hash: String = chars[hash_start..hash_end].iter().collect();

            let mut file_start = hash_end;
            while file_start < chars.len() && chars[file_start].is_whitespace() {
                file_start += 1;
            }
            let mut file_part: String = if file_start < chars.len() {
                chars[file_start..].iter().collect()
            } else {
                String::new()
            };
            if hash.is_empty() || file_part.is_empty() {
                continue;
            }
            if file_part.starts_with('*') {
                file_part = file_part[1..].to_string();
            }
            let file_in_line = file_name_of(&file_part);
            if !file_in_line.eq_ignore_ascii_case(&target) {
                continue;
            }
            if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            return Some(hash.to_ascii_uppercase());
        }
        None
    }

    pub fn compute_file_sha256_hex(file_path: &str) -> Result<String, UpdateError> {
        let bytes = fs::read(file_path)?;
        let digest = Sha256::digest(&bytes);
        Ok(hex_upper(&digest))
    }

    pub fn check_latest<C: ReleaseHttpClient + ?Sized>(
        client: &C,
        current_version: Version,
        preferred_variant: PublishVariant,
        api_url: Option<&str>,
    ) -> UpdateCheckResult {
        let normalized = Version::normalize(&current_version);
        let url = api_url.unwrap_or(DEFAULT_LATEST_RELEASE_API_URL);
        let user_agent = format!("Fenxiang/{}", normalized);
        let response = match client.get(url, Some(&user_agent), Some("application/vnd.github+json"))
        {
            Ok(r) => r,
            Err(UpdateTransportError::Timeout) => {
                return UpdateCheckResult {
                    has_update: false,
                    current_version: normalized,
                    latest: None,
                    error_message: Some("更新检查超时，请稍后重试。".to_string()),
                }
            }
            Err(_) => {
                return UpdateCheckResult {
                    has_update: false,
                    current_version: normalized,
                    latest: None,
                    error_message: Some(
                        "无法连接到更新服务器，请检查网络后重试。".to_string(),
                    ),
                }
            }
        };
        let json = String::from_utf8_lossy(&response.bytes);
        let latest = match Self::parse_latest_release_json(&json, preferred_variant) {
            Some(l) => l,
            None => {
                return UpdateCheckResult {
                    has_update: false,
                    current_version: normalized,
                    latest: None,
                    error_message: Some("未找到可用的正式发布版本。".to_string()),
                }
            }
        };
        let has_update = latest.version > normalized;
        UpdateCheckResult {
            has_update,
            current_version: normalized,
            latest: Some(latest),
            error_message: None,
        }
    }

    pub fn download_and_verify<C: ReleaseHttpClient + ?Sized>(
        client: &C,
        release: &ReleaseUpdateInfo,
        destination_directory: &str,
        mut progress: Option<&mut dyn FnMut(UpdateDownloadProgress)>,
    ) -> Result<String, UpdateError> {
        if !Self::is_trusted_download_url(Some(&release.asset_download_url)) {
            return Err(UpdateError::InvalidData(
                "the release asset download url is not trusted.".to_string(),
            ));
        }
        if release.asset_name.is_empty() {
            return Err(UpdateError::InvalidData(
                "the release asset name must be a single file name.".to_string(),
            ));
        }
        let safe_name = file_name_of(&release.asset_name);
        if safe_name != release.asset_name {
            return Err(UpdateError::InvalidData(
                "the release asset name must be a single file name.".to_string(),
            ));
        }

        fs::create_dir_all(destination_directory)?;
        let final_path = Path::new(destination_directory).join(&safe_name);
        let final_str = final_path.to_string_lossy().into_owned();
        let part_str = format!("{}.part", final_str);

        let result = (|| -> Result<String, UpdateError> {
            let response = client
                .get(&release.asset_download_url, None, None)
                .map_err(UpdateError::Transport)?;
            let total_bytes = response.content_length.unwrap_or(0) as i64;
            {
                let mut file = fs::File::create(&part_str)?;
                let mut total_read = 0i64;
                for chunk in response.bytes.chunks(81920) {
                    file.write_all(chunk)?;
                    total_read += chunk.len() as i64;
                    if let Some(cb) = progress.as_deref_mut() {
                        cb(UpdateDownloadProgress {
                            bytes_received: total_read,
                            total_bytes,
                        });
                    }
                }
                file.flush()?;
            }

            let downloaded_length = fs::metadata(&part_str)?.len() as i64;
            if downloaded_length < 2 {
                return Err(UpdateError::InvalidData(
                    "the downloaded asset is too small to be a PE image.".to_string(),
                ));
            }
            let header = fs::read(&part_str)?;
            if header[0] != 0x4D || header[1] != 0x5A {
                return Err(UpdateError::InvalidData(
                    "the downloaded asset is missing the MZ header.".to_string(),
                ));
            }
            if release.asset_size_bytes > 0 && downloaded_length != release.asset_size_bytes {
                return Err(UpdateError::InvalidData(
                    "the downloaded asset size does not match the announced size.".to_string(),
                ));
            }

            if let Some(checksums_url) = &release.checksums_download_url {
                if !checksums_url.trim().is_empty() {
                    if !Self::is_trusted_download_url(Some(checksums_url)) {
                        return Err(UpdateError::InvalidData(
                            "the checksums download url is not trusted.".to_string(),
                        ));
                    }
                    let checksums_response = client
                        .get(checksums_url, None, None)
                        .map_err(UpdateError::Transport)?;
                    let checksums_text =
                        String::from_utf8_lossy(&checksums_response.bytes).into_owned();
                    let expected =
                        match Self::try_find_expected_sha256(&checksums_text, &release.asset_name) {
                            Some(s) => s,
                            None => {
                                return Err(UpdateError::InvalidData(
                                    "no SHA256 entry was found for the downloaded asset."
                                        .to_string(),
                                ))
                            }
                        };
                    let actual = Self::compute_file_sha256_hex(&part_str)?;
                    if !actual.eq_ignore_ascii_case(&expected) {
                        return Err(UpdateError::InvalidData(
                            "the downloaded asset SHA256 does not match the published checksum."
                                .to_string(),
                        ));
                    }
                }
            }

            move_overwrite(&part_str, &final_str)?;
            Ok(final_str.clone())
        })();

        if result.is_err() {
            let _ = try_delete(&part_str);
        }
        result
    }
}

fn parse_version(span: &str) -> Option<Version> {
    if !span.is_ascii() {
        return None;
    }
    let parts: Vec<&str> = span.split('.').collect();
    if parts.len() < 2 || parts.len() > 4 {
        return None;
    }
    let mut numbers = Vec::new();
    for part in &parts {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let n: i64 = part.parse().ok()?;
        if n < 0 || n > i32::MAX as i64 {
            return None;
        }
        numbers.push(n as i32);
    }
    let major = numbers[0];
    let minor = numbers[1];
    let build = if numbers.len() >= 3 {
        numbers[2].max(0)
    } else {
        0
    };
    Some(Version {
        major,
        minor,
        build,
    })
}

fn file_name_of(path: &str) -> String {
    path.rsplit(|c| c == '\\' || c == '/')
        .next()
        .unwrap_or("")
        .to_string()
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
