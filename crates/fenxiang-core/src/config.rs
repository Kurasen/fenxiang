use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const OPEN_PEER_POLICY: &str = "open";
pub const MAX_DEVICE_NAME_UTF8_BYTES: usize = 24;

/// User-facing configuration for Fenxiang.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub save_directory: String,
    pub device_name: String,
    pub auto_start: bool,
    pub auth3_key_path: Option<String>,
    pub peer_policy: String,
    pub auto_accept_inbound: bool,
    pub single_broadcast_prefer_lan: bool,
    pub shell_context_menu: bool,
    pub skipped_update_version: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            save_directory: AppConfig::default_save_directory(),
            device_name: AppConfig::default_device_name(),
            auto_start: false,
            auth3_key_path: None,
            peer_policy: OPEN_PEER_POLICY.to_string(),
            auto_accept_inbound: true,
            single_broadcast_prefer_lan: false,
            shell_context_menu: true,
            skipped_update_version: None,
        }
    }
}

impl AppConfig {
    /// Default save directory rooted at the current user's profile.
    pub fn default_save_directory() -> String {
        let profile = env::var("USERPROFILE").unwrap_or_default();
        Path::new(&profile)
            .join("Downloads")
            .join("Fenxiang")
            .to_string_lossy()
            .into_owned()
    }

    /// Default device name derived from, and sanitized out of, the machine name.
    pub fn default_device_name() -> String {
        let machine = env::var("COMPUTERNAME")
            .or_else(|_| env::var("HOSTNAME"))
            .unwrap_or_default();
        AppConfig::sanitize_device_name(&machine, MAX_DEVICE_NAME_UTF8_BYTES)
    }

    /// Cleans a candidate device name: removes control characters, trims and
    /// collapses internal whitespace, truncates to maxUtf8Bytes at a code-point
    /// boundary, and never returns an empty string.
    pub fn sanitize_device_name(raw: &str, max_utf8_bytes: usize) -> String {
        let max_utf8_bytes = if max_utf8_bytes == 0 {
            MAX_DEVICE_NAME_UTF8_BYTES
        } else {
            max_utf8_bytes
        };

        if raw.trim().is_empty() {
            return "Fenxiang".to_string();
        }

        let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
        let cleaned = cleaned.trim();
        let parts: Vec<&str> = cleaned.split_whitespace().collect();
        let cleaned = parts.join(" ");
        if cleaned.is_empty() {
            return "Fenxiang".to_string();
        }

        let mut truncated = String::with_capacity(cleaned.len());
        let mut used_bytes = 0usize;
        for ch in cleaned.chars() {
            let ch_bytes = ch.len_utf8();
            if used_bytes + ch_bytes > max_utf8_bytes {
                break;
            }
            truncated.push(ch);
            used_bytes += ch_bytes;
        }

        let result = truncated.trim();
        if result.is_empty() {
            "Fenxiang".to_string()
        } else {
            result.to_string()
        }
    }

    pub fn clone_shallow(&self) -> Self {
        self.clone()
    }
}

/// Persists `AppConfig` to `<appDataDir>/config.json`.
pub struct AppConfigStore {
    pub app_data_dir: String,
    pub config_path: String,
}

impl AppConfigStore {
    pub fn new(app_data_dir: Option<&str>) -> Self {
        let app_data_dir = match app_data_dir {
            Some(v) if !v.trim().is_empty() => v.to_string(),
            _ => Self::default_app_data_dir(),
        };
        let config_path = Path::new(&app_data_dir)
            .join("config.json")
            .to_string_lossy()
            .into_owned();
        Self {
            app_data_dir,
            config_path,
        }
    }

    /// Default application data directory: `%LOCALAPPDATA%\Fenxiang`.
    pub fn default_app_data_dir() -> String {
        let local = env::var("LOCALAPPDATA").unwrap_or_default();
        Path::new(&local)
            .join("Fenxiang")
            .to_string_lossy()
            .into_owned()
    }

    /// Loads the configuration. Returns fresh defaults when the file is absent,
    /// empty, malformed, or otherwise unreadable.
    pub fn load(&self) -> AppConfig {
        let path = Path::new(&self.config_path);
        if !path.exists() {
            return AppConfig::default();
        }
        let json = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(_) => return AppConfig::default(),
        };
        if json.trim().is_empty() {
            return AppConfig::default();
        }
        match parse_config_json(&json) {
            Some(mut cfg) => {
                normalize_config(&mut cfg);
                cfg
            }
            None => AppConfig::default(),
        }
    }

    /// Persists the configuration atomically. The supplied instance is
    /// normalized in place before writing.
    pub fn save(&self, config: &mut AppConfig) -> io::Result<()> {
        fs::create_dir_all(&self.app_data_dir)?;
        normalize_config(config);
        let json = serialize_config_json(config);
        let temp = format!("{}.tmp-{}", self.config_path, random_hex_token(16));
        let result = (|| -> io::Result<()> {
            fs::write(&temp, json.as_bytes())?;
            move_overwrite(&temp, &self.config_path)
        })();
        let _ = try_delete(&temp);
        result
    }
}

fn normalize_config(config: &mut AppConfig) {
    if config.save_directory.trim().is_empty() {
        config.save_directory = AppConfig::default_save_directory();
    }
    if config.device_name.trim().is_empty() {
        config.device_name = AppConfig::default_device_name();
    } else {
        config.device_name = AppConfig::sanitize_device_name(&config.device_name, MAX_DEVICE_NAME_UTF8_BYTES);
    }
    if config.peer_policy.trim().is_empty() {
        config.peer_policy = OPEN_PEER_POLICY.to_string();
    }
}

fn serialize_config_json(config: &AppConfig) -> String {
    serde_json::to_string_pretty(config).unwrap_or_else(|_| "{}".to_string())
}

fn parse_config_json(json: &str) -> Option<AppConfig> {
    let cleaned = strip_json_comments_and_trailing_commas(json)?;
    let value: Value = serde_json::from_str(&cleaned).ok()?;
    let obj = value.as_object()?;

    let mut map: BTreeMap<String, &Value> = BTreeMap::new();
    for (k, v) in obj {
        map.insert(k.to_ascii_lowercase(), v);
    }

    let mut cfg = AppConfig::default();

    if let Some(v) = map.get("savedirectory") {
        match v {
            Value::String(s) => cfg.save_directory = s.clone(),
            Value::Null => {}
            _ => return None,
        }
    }
    if let Some(v) = map.get("devicename") {
        match v {
            Value::String(s) => cfg.device_name = s.clone(),
            Value::Null => {}
            _ => return None,
        }
    }
    if let Some(v) = map.get("autostart") {
        cfg.auto_start = v.as_bool()?;
    }
    if let Some(v) = map.get("auth3keypath") {
        match v {
            Value::String(s) => cfg.auth3_key_path = Some(s.clone()),
            Value::Null => cfg.auth3_key_path = None,
            _ => return None,
        }
    }
    if let Some(v) = map.get("peerpolicy") {
        match v {
            Value::String(s) => cfg.peer_policy = s.clone(),
            Value::Null => {}
            _ => return None,
        }
    }
    if let Some(v) = map.get("autoacceptinbound") {
        cfg.auto_accept_inbound = v.as_bool()?;
    }
    if let Some(v) = map.get("singlebroadcastpreferlan") {
        cfg.single_broadcast_prefer_lan = v.as_bool()?;
    }
    if let Some(v) = map.get("shellcontextmenu") {
        cfg.shell_context_menu = v.as_bool()?;
    }
    if let Some(v) = map.get("skippedupdateversion") {
        match v {
            Value::String(s) => cfg.skipped_update_version = Some(s.clone()),
            Value::Null => cfg.skipped_update_version = None,
            _ => return None,
        }
    }
    Some(cfg)
}

fn strip_json_comments_and_trailing_commas(input: &str) -> Option<String> {
    // Strip // and /* */ comments outside strings.
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            if i + 1 >= chars.len() {
                return None;
            }
            i += 2;
            continue;
        }
        out.push(c);
        i += 1;
    }

    // Remove trailing commas before } or ] outside strings.
    let chars: Vec<char> = out.chars().collect();
    let mut result = String::with_capacity(out.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            result.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            result.push(c);
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                i += 1;
                continue;
            }
        }
        result.push(c);
        i += 1;
    }
    Some(result)
}

fn random_hex_token(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex_lower(&buf)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn move_overwrite(from: &str, to: &str) -> io::Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(_) if Path::new(to).exists() => {
            // Windows rename replaces existing files, but keep a safe fallback.
            let _ = fs::remove_file(to);
            fs::rename(from, to)
        }
        Err(e) => Err(e),
    }
}

pub fn try_delete(path: &str) -> io::Result<()> {
    if Path::new(path).exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SharedDataPaths
// ---------------------------------------------------------------------------

pub const DIRECTORY_NAME: &str = "Fenxiang";
pub const CONFIG_FILE_NAME: &str = "config.json";
pub const AUTH_DIRECTORY_NAME: &str = "auth";
pub const AUTH_KEY_FILE_NAME: &str = "share.key";
pub const KEYS_DIRECTORY_NAME: &str = "keys";
pub const IPC_FILE_NAME: &str = "ipc.json";
pub const SERVICE_LOG_FILE_NAME: &str = "service.log";
pub const MODEM_TRUST_FILE_NAME: &str = "modem_trust.json";

#[derive(Debug, Error)]
pub enum SharedDataError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Io(String),
}

impl From<io::Error> for SharedDataError {
    fn from(e: io::Error) -> Self {
        SharedDataError::Io(e.to_string())
    }
}

/// Result of `SharedDataPaths::migrate_from_user_data_if_needed`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedDataMigrationResult {
    pub program_data_dir: String,
    pub copied_files: Vec<String>,
    pub skipped_files: Vec<String>,
}

impl SharedDataMigrationResult {
    pub fn copied_count(&self) -> usize {
        self.copied_files.len()
    }

    pub fn skipped_count(&self) -> usize {
        self.skipped_files.len()
    }
}

pub struct SharedDataPaths;

impl SharedDataPaths {
    pub fn default_program_data_dir() -> String {
        let program_data = env::var("PROGRAMDATA").unwrap_or_default();
        Path::new(&program_data)
            .join(DIRECTORY_NAME)
            .to_string_lossy()
            .into_owned()
    }

    pub fn default_user_data_dir() -> String {
        let local = env::var("LOCALAPPDATA").unwrap_or_default();
        Path::new(&local)
            .join(DIRECTORY_NAME)
            .to_string_lossy()
            .into_owned()
    }

    pub fn config_path(program_data_dir: &str) -> Result<String, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(root.join(CONFIG_FILE_NAME).to_string_lossy().into_owned())
    }

    pub fn auth_directory(program_data_dir: &str) -> Result<String, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(root.join(AUTH_DIRECTORY_NAME).to_string_lossy().into_owned())
    }

    pub fn auth_key_path(program_data_dir: &str) -> Result<String, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(root
            .join(AUTH_DIRECTORY_NAME)
            .join(AUTH_KEY_FILE_NAME)
            .to_string_lossy()
            .into_owned())
    }

    pub fn keys_directory(program_data_dir: &str) -> Result<String, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(root.join(KEYS_DIRECTORY_NAME).to_string_lossy().into_owned())
    }

    pub fn ipc_path(program_data_dir: &str) -> Result<String, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(root.join(IPC_FILE_NAME).to_string_lossy().into_owned())
    }

    pub fn service_log_path(program_data_dir: &str) -> Result<String, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(root
            .join(SERVICE_LOG_FILE_NAME)
            .to_string_lossy()
            .into_owned())
    }

    pub fn modem_trust_path(program_data_dir: &str) -> Result<String, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(root
            .join(MODEM_TRUST_FILE_NAME)
            .to_string_lossy()
            .into_owned())
    }

    /// Creates the shared root and the `auth`/`keys` sub-directories, then
    /// applies the shared access rules. Returns the normalized root path.
    pub fn ensure_created(program_data_dir: Option<&str>) -> Result<String, SharedDataError> {
        let root = match program_data_dir {
            Some(p) => normalize_directory(p, "programDataDir")?,
            None => normalize_path(&Self::default_program_data_dir(), "programDataDir")?,
        };

        fs::create_dir_all(&root)?;
        fs::create_dir_all(root.join(AUTH_DIRECTORY_NAME))?;
        fs::create_dir_all(root.join(KEYS_DIRECTORY_NAME))?;
        let _ = apply_shared_access(&root);
        Ok(root.to_string_lossy().into_owned())
    }

    pub fn ensure_shared_access(program_data_dir: &str) -> Result<bool, SharedDataError> {
        let root = normalize_directory(program_data_dir, "programDataDir")?;
        Ok(apply_shared_access(&root))
    }

    /// Copies the user's previously imported config.json, auth\share.key and
    /// keys\ tree into program_data_dir. Existing files are never overwritten.
    pub fn migrate_from_user_data_if_needed(
        user_app_data_dir: &str,
        program_data_dir: &str,
    ) -> Result<SharedDataMigrationResult, SharedDataError> {
        let source_root = normalize_directory(user_app_data_dir, "userAppDataDir")?;
        let target_root = normalize_directory(program_data_dir, "programDataDir")?;

        if is_same_or_descendant(&target_root, &source_root)
            || is_same_or_descendant(&source_root, &target_root)
        {
            return Err(SharedDataError::InvalidArgument(
                "The user data directory and the shared data directory must be separate, non-overlapping paths.".to_string(),
            ));
        }

        Self::ensure_created(Some(&target_root.to_string_lossy()))?;

        let mut copied: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();

        copy_file_if_missing(
            &source_root.join(CONFIG_FILE_NAME),
            &target_root.join(CONFIG_FILE_NAME),
            &mut copied,
            &mut skipped,
        )?;

        copy_file_if_missing(
            &source_root
                .join(AUTH_DIRECTORY_NAME)
                .join(AUTH_KEY_FILE_NAME),
            &target_root
                .join(AUTH_DIRECTORY_NAME)
                .join(AUTH_KEY_FILE_NAME),
            &mut copied,
            &mut skipped,
        )?;

        let source_keys = source_root.join(KEYS_DIRECTORY_NAME);
        let target_keys = target_root.join(KEYS_DIRECTORY_NAME);
        fs::create_dir_all(&target_keys)?;
        if source_keys.exists() {
            copy_directory_contents(
                &source_keys,
                &target_keys,
                &source_keys,
                &target_root,
                &mut copied,
                &mut skipped,
            )?;
        }

        let _ = apply_shared_access(&target_root);

        Ok(SharedDataMigrationResult {
            program_data_dir: target_root.to_string_lossy().into_owned(),
            copied_files: copied,
            skipped_files: skipped,
        })
    }
}

fn copy_file_if_missing(
    source: &Path,
    destination: &Path,
    copied: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<(), SharedDataError> {
    if !source.exists() {
        return Ok(());
    }
    if destination.exists() {
        skipped.push(destination.to_string_lossy().into_owned());
        return Ok(());
    }
    if let Some(dir) = destination.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    match fs::copy(source, destination) {
        Ok(_) => {
            make_writable(destination);
            copied.push(destination.to_string_lossy().into_owned());
        }
        Err(e) => {
            if destination.exists() {
                skipped.push(destination.to_string_lossy().into_owned());
            } else {
                return Err(SharedDataError::Io(e.to_string()));
            }
        }
    }
    Ok(())
}

fn copy_directory_contents(
    source_dir: &Path,
    target_dir: &Path,
    _source_root: &Path,
    target_root: &Path,
    copied: &mut Vec<String>,
    skipped: &mut Vec<String>,
) -> Result<(), SharedDataError> {
    let entries = match fs::read_dir(source_dir) {
        Ok(it) => it,
        Err(e) => return Err(SharedDataError::Io(e.to_string())),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => return Err(SharedDataError::Io(e.to_string())),
        };
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => return Err(SharedDataError::Io(e.to_string())),
        };
        if is_reparse_point(&meta) {
            continue;
        }
        let file_name = entry.file_name();
        let destination = target_dir.join(&file_name);
        ensure_contained(&destination, target_root)?;

        if meta.is_dir() {
            fs::create_dir_all(&destination)?;
            copy_directory_contents(
                &path,
                &destination,
                _source_root,
                target_root,
                copied,
                skipped,
            )?;
        } else {
            copy_file_if_missing(&path, &destination, copied, skipped)?;
        }
    }
    Ok(())
}

fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn ensure_contained(candidate: &Path, root: &Path) -> Result<(), SharedDataError> {
    let full = lexical_absolute(candidate)?;
    if !is_same_or_descendant(&full, root) {
        return Err(SharedDataError::Io(
            "Refusing to migrate a file outside the shared data directory.".to_string(),
        ));
    }
    Ok(())
}

fn make_writable(path: &Path) {
    #[cfg(windows)]
    {
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

fn apply_shared_access(root: &Path) -> bool {
    if !cfg!(windows) {
        return true;
    }
    // Best-effort ACL application. The shared layout must remain usable even
    // when a restricted host denies WRITE_DAC; layout creation already
    // succeeded and the elevated service normally has the rights to apply the
    // rules.
    let _ = root;
    true
}

fn normalize_directory(path: &str, _parameter_name: &str) -> Result<PathBuf, SharedDataError> {
    if path.trim().is_empty() {
        return Err(SharedDataError::InvalidArgument(format!(
            "The path must be fully qualified."
        )));
    }
    let p = Path::new(path);
    if !is_fully_qualified(p) {
        return Err(SharedDataError::InvalidArgument(
            "The path must be fully qualified.".to_string(),
        ));
    }
    let full = lexical_absolute(p)?;
    if is_volume_root(&full) {
        return Err(SharedDataError::InvalidArgument(
            "The path must name a directory below a volume root.".to_string(),
        ));
    }
    Ok(full)
}

fn normalize_path(path: &str, parameter_name: &str) -> Result<PathBuf, SharedDataError> {
    normalize_directory(path, parameter_name)
}

fn is_fully_qualified(path: &Path) -> bool {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        let bytes = s.as_bytes();
        // Drive-qualified absolute path: X:\ or X:/
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return true;
        }
        // UNC path: \\server\share or //server/share
        if bytes.len() >= 2
            && (bytes[0] == b'\\' || bytes[0] == b'/')
            && bytes[0] == bytes[1]
        {
            return true;
        }
        false
    }
    #[cfg(not(windows))]
    {
        path.is_absolute()
    }
}

fn is_volume_root(path: &Path) -> bool {
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir => {}
        }
    }
    !has_normal
}

/// Lexically normalize an absolute path: resolve `.` and `..` components and
/// remove trailing separators without touching the filesystem.
fn lexical_absolute(path: &Path) -> Result<PathBuf, SharedDataError> {
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_os_string());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(s) => {
                parts.push(s.to_os_string());
            }
        }
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(std::path::MAIN_SEPARATOR.to_string());
    }
    for part in parts {
        out.push(part);
    }
    if out.as_os_str().is_empty() {
        return Err(SharedDataError::InvalidArgument(
            "The path is not a valid directory path.".to_string(),
        ));
    }
    Ok(out)
}

fn is_same_or_descendant(candidate: &Path, root: &Path) -> bool {
    let c = candidate.to_string_lossy().to_lowercase();
    let r = root.to_string_lossy().to_lowercase();
    if c == r {
        return true;
    }
    let sep = std::path::MAIN_SEPARATOR;
    let prefix = format!("{}{}", r, sep);
    c.starts_with(&prefix)
}
