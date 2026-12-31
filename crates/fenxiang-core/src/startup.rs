use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StartupError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    PlatformNotSupported(String),
    #[error("{0}")]
    InvalidOperation(String),
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Io(String),
}

/// Abstraction over an OS auto-start registry/mechanism.
pub trait AutoStartStore {
    fn is_enabled(&self, app_name: &str) -> Result<bool, StartupError>;
    fn enable(&self, app_name: &str, executable_path: &str) -> Result<(), StartupError>;
    fn disable(&self, app_name: &str) -> Result<(), StartupError>;
}

/// High-level auto-start facade for the fixed application name "Fenxiang".
pub struct AutoStartManager<S: AutoStartStore> {
    store: S,
}

impl<S: AutoStartStore> AutoStartManager<S> {
    pub const APP_NAME: &'static str = "Fenxiang";

    pub fn new(store: S) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn into_store(self) -> S {
        self.store
    }

    pub fn is_enabled(&self) -> Result<bool, StartupError> {
        self.store.is_enabled(Self::APP_NAME)
    }

    pub fn enable(&self, executable_path: &str) -> Result<(), StartupError> {
        self.store.enable(Self::APP_NAME, executable_path)
    }

    pub fn disable(&self) -> Result<(), StartupError> {
        self.store.disable(Self::APP_NAME)
    }

    pub fn apply(&self, enabled: bool, executable_path: &str) -> Result<(), StartupError> {
        if enabled {
            self.enable(executable_path)
        } else {
            self.disable()
        }
    }
}

impl AutoStartManager<WindowsRegistryAutoStartStore> {
    pub fn create_windows() -> Self {
        Self::new(WindowsRegistryAutoStartStore::default())
    }
}

/// In-memory auto-start store for tests and non-Windows hosts.
#[derive(Debug, Default)]
pub struct MemoryAutoStartStore {
    pub entries: RefCell<HashMap<String, String>>,
}

impl AutoStartStore for MemoryAutoStartStore {
    fn is_enabled(&self, app_name: &str) -> Result<bool, StartupError> {
        Ok(self.entries.borrow().contains_key(app_name))
    }

    fn enable(&self, app_name: &str, executable_path: &str) -> Result<(), StartupError> {
        self.entries
            .borrow_mut()
            .insert(app_name.to_string(), format!("\"{}\"", executable_path));
        Ok(())
    }

    fn disable(&self, app_name: &str) -> Result<(), StartupError> {
        self.entries.borrow_mut().remove(app_name);
        Ok(())
    }
}

/// Shared handle wrapper so a test can keep a clone of the in-memory store.
#[derive(Debug, Clone)]
pub struct SharedAutoStartStore(pub Rc<MemoryAutoStartStore>);

impl AutoStartStore for SharedAutoStartStore {
    fn is_enabled(&self, app_name: &str) -> Result<bool, StartupError> {
        self.0.is_enabled(app_name)
    }
    fn enable(&self, app_name: &str, executable_path: &str) -> Result<(), StartupError> {
        self.0.enable(app_name, executable_path)
    }
    fn disable(&self, app_name: &str) -> Result<(), StartupError> {
        self.0.disable(app_name)
    }
}

pub const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const CONTEXT_MENU_KEY_PATH: &str = r"Software\Classes\*\shell\FenxiangSend";
pub const CONTEXT_MENU_COMMAND_KEY_PATH: &str =
    r"Software\Classes\*\shell\FenxiangSend\command";
pub const CONTEXT_MENU_TEXT: &str = "发送";

#[cfg(not(windows))]
pub struct WindowsRegistryAutoStartStore;

#[cfg(not(windows))]
impl Default for WindowsRegistryAutoStartStore {
    fn default() -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl AutoStartStore for WindowsRegistryAutoStartStore {
    fn is_enabled(&self, app_name: &str) -> Result<bool, StartupError> {
        if app_name.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "appName must not be blank".to_string(),
            ));
        }
        Ok(false)
    }
    fn enable(&self, app_name: &str, executable_path: &str) -> Result<(), StartupError> {
        if app_name.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "appName must not be blank".to_string(),
            ));
        }
        if executable_path.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "executablePath must not be blank".to_string(),
            ));
        }
        Err(StartupError::PlatformNotSupported(
            "Auto-start registry is only available on Windows.".to_string(),
        ))
    }
    fn disable(&self, app_name: &str) -> Result<(), StartupError> {
        if app_name.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "appName must not be blank".to_string(),
            ));
        }
        Err(StartupError::PlatformNotSupported(
            "Auto-start registry is only available on Windows.".to_string(),
        ))
    }
}

#[cfg(windows)]
mod win_registry {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, WIN32_ERROR,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
    };

    pub struct RegKey(pub HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn win_err(code: WIN32_ERROR, context: &str) -> StartupError {
        StartupError::Io(format!("{} (win32 error {})", context, code.0))
    }

    pub fn open_key(root: HKEY, subkey: &str, writable: bool) -> Result<Option<RegKey>, StartupError> {
        let path = wide(subkey);
        let access: REG_SAM_FLAGS = if writable { KEY_READ | KEY_WRITE } else { KEY_READ };
        let mut result = HKEY::default();
        let code = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(path.as_ptr()),
                Some(0),
                access,
                &mut result,
            )
        };
        if code == windows::Win32::Foundation::ERROR_SUCCESS {
            Ok(Some(RegKey(result)))
        } else if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            Ok(None)
        } else if code == ERROR_ACCESS_DENIED {
            Err(StartupError::Unauthorized(format!("Access denied opening registry key: {}", subkey)))
        } else {
            Err(win_err(code, "Unable to open registry key"))
        }
    }

    pub fn create_key(root: HKEY, subkey: &str) -> Result<RegKey, StartupError> {
        let mut current: Option<RegKey> = None;
        let mut current_root = root;
        for segment in subkey.split('\\').filter(|s| !s.is_empty()) {
            let path = wide(segment);
            let mut result = HKEY::default();
            let code = unsafe {
                RegCreateKeyExW(
                    current_root,
                    PCWSTR(path.as_ptr()),
                    None,
                    PCWSTR::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_READ | KEY_WRITE,
                    None,
                    &mut result,
                    None,
                )
            };
            if code != windows::Win32::Foundation::ERROR_SUCCESS {
                return Err(win_err(code, "Unable to create registry key"));
            }
            let key = RegKey(result);
            current_root = key.0;
            current = Some(key);
        }
        match current {
            Some(key) => Ok(key),
            None => Err(StartupError::InvalidOperation(
                "Unable to open the HKCU Run registry key.".to_string(),
            )),
        }
    }

    pub fn query_string(key: &RegKey, value_name: &str) -> Result<Option<String>, StartupError> {
        let name = wide(value_name);
        let mut value_type = REG_VALUE_TYPE::default();
        let mut size = 0u32;
        let code = unsafe {
            RegQueryValueExW(
                key.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut size),
            )
        };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if code != windows::Win32::Foundation::ERROR_SUCCESS {
            return Err(win_err(code, "Unable to query registry value"));
        }
        if size == 0 {
            return Ok(Some(String::new()));
        }
        let mut data = vec![0u8; size as usize];
        let code = unsafe {
            RegQueryValueExW(
                key.0,
                PCWSTR(name.as_ptr()),
                None,
                Some(&mut value_type),
                Some(data.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return Ok(None);
        }
        if code != windows::Win32::Foundation::ERROR_SUCCESS {
            return Err(win_err(code, "Unable to query registry value"));
        }
        if value_type != REG_SZ && value_type != windows::Win32::System::Registry::REG_EXPAND_SZ {
            return Ok(None);
        }
        let mut utf16: Vec<u16> = data
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        while utf16.last() == Some(&0) {
            utf16.pop();
        }
        Ok(Some(String::from_utf16_lossy(&utf16)))
    }

    pub fn set_string(key: &RegKey, value_name: &str, value: &str) -> Result<(), StartupError> {
        let name = wide(value_name);
        let data: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let mut bytes = Vec::with_capacity(data.len() * 2);
        for unit in data {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let code = unsafe {
            RegSetValueExW(key.0, PCWSTR(name.as_ptr()), None, REG_SZ, Some(&bytes))
        };
        if code != windows::Win32::Foundation::ERROR_SUCCESS {
            return Err(win_err(code, "Unable to set registry value"));
        }
        Ok(())
    }

    pub fn delete_value(key: &RegKey, value_name: &str) -> Result<(), StartupError> {
        let name = wide(value_name);
        let code = unsafe { RegDeleteValueW(key.0, PCWSTR(name.as_ptr())) };
        if code == windows::Win32::Foundation::ERROR_SUCCESS
            || code == ERROR_FILE_NOT_FOUND
            || code == ERROR_PATH_NOT_FOUND
        {
            Ok(())
        } else {
            Err(win_err(code, "Unable to delete registry value"))
        }
    }

    pub fn delete_tree(root: HKEY, subkey: &str) -> Result<(), StartupError> {
        let path = wide(subkey);
        let code = unsafe { RegDeleteTreeW(root, PCWSTR(path.as_ptr())) };
        if code == windows::Win32::Foundation::ERROR_SUCCESS
            || code == ERROR_FILE_NOT_FOUND
            || code == ERROR_PATH_NOT_FOUND
        {
            Ok(())
        } else if code == ERROR_ACCESS_DENIED {
            Err(StartupError::Unauthorized(
                "Access denied deleting registry key".to_string(),
            ))
        } else {
            // Best-effort cleanup; a locked key must not break the UI.
            Ok(())
        }
    }

    pub fn hkcu() -> HKEY {
        HKEY_CURRENT_USER
    }
}

#[cfg(windows)]
pub struct WindowsRegistryAutoStartStore {
    pub root_key: windows::Win32::System::Registry::HKEY,
    pub run_key_path: String,
}

#[cfg(windows)]
impl Default for WindowsRegistryAutoStartStore {
    fn default() -> Self {
        Self {
            root_key: win_registry::hkcu(),
            run_key_path: RUN_KEY_PATH.to_string(),
        }
    }
}

#[cfg(windows)]
impl WindowsRegistryAutoStartStore {
    pub fn with_path(root_key: windows::Win32::System::Registry::HKEY, run_key_path: &str) -> Self {
        Self {
            root_key,
            run_key_path: run_key_path.to_string(),
        }
    }

    pub fn with_run_key_path(run_key_path: &str) -> Self {
        Self {
            root_key: win_registry::hkcu(),
            run_key_path: run_key_path.to_string(),
        }
    }
}

#[cfg(windows)]
impl AutoStartStore for WindowsRegistryAutoStartStore {
    fn is_enabled(&self, app_name: &str) -> Result<bool, StartupError> {
        if app_name.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "appName must not be blank".to_string(),
            ));
        }
        let key = match win_registry::open_key(self.root_key, &self.run_key_path, false)? {
            Some(k) => k,
            None => return Ok(false),
        };
        let value = win_registry::query_string(&key, app_name)?;
        Ok(match value {
            Some(s) => !s.is_empty(),
            None => false,
        })
    }

    fn enable(&self, app_name: &str, executable_path: &str) -> Result<(), StartupError> {
        if app_name.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "appName must not be blank".to_string(),
            ));
        }
        if executable_path.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "executablePath must not be blank".to_string(),
            ));
        }
        let key = win_registry::create_key(self.root_key, &self.run_key_path).map_err(|e| match e {
            StartupError::Io(_) => StartupError::InvalidOperation(
                "Unable to open the HKCU Run registry key.".to_string(),
            ),
            other => other,
        })?;
        let quoted = format!("\"{}\"", executable_path);
        win_registry::set_string(&key, app_name, &quoted)
    }

    fn disable(&self, app_name: &str) -> Result<(), StartupError> {
        if app_name.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "appName must not be blank".to_string(),
            ));
        }
        let key = match win_registry::open_key(self.root_key, &self.run_key_path, true)? {
            Some(k) => k,
            None => return Ok(()),
        };
        if win_registry::query_string(&key, app_name)?.is_some() {
            win_registry::delete_value(&key, app_name)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// ContextMenuManager
// ---------------------------------------------------------------------------

pub trait ContextMenuStore {
    fn sub_key_exists(&self, sub_key: &str) -> Result<bool, StartupError>;
    fn get_value(&self, sub_key: &str, value_name: Option<&str>) -> Result<Option<String>, StartupError>;
    fn set_value(
        &self,
        sub_key: &str,
        value_name: Option<&str>,
        value: &str,
    ) -> Result<(), StartupError>;
    fn delete_sub_key_tree(&self, sub_key: &str) -> Result<(), StartupError>;
}

pub struct ContextMenuManager<S: ContextMenuStore> {
    store: S,
}

impl<S: ContextMenuStore> ContextMenuManager<S> {
    pub const MENU_KEY_PATH: &'static str = CONTEXT_MENU_KEY_PATH;
    pub const COMMAND_KEY_PATH: &'static str = CONTEXT_MENU_COMMAND_KEY_PATH;
    pub const MENU_TEXT: &'static str = CONTEXT_MENU_TEXT;

    pub fn new(store: S) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn is_enabled(&self) -> Result<bool, StartupError> {
        if !self.store.sub_key_exists(Self::MENU_KEY_PATH)? {
            return Ok(false);
        }
        let value = self.store.get_value(Self::MENU_KEY_PATH, None)?;
        Ok(match value {
            Some(v) => !v.trim().is_empty(),
            None => false,
        })
    }

    pub fn enable(&self, executable_path: &str) -> Result<(), StartupError> {
        if executable_path.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "executablePath must not be blank".to_string(),
            ));
        }
        let quoted = format!("\"{}\"", executable_path);
        self.store
            .set_value(Self::MENU_KEY_PATH, None, Self::MENU_TEXT)?;
        self.store
            .set_value(Self::MENU_KEY_PATH, Some("Icon"), &format!("{},0", quoted))?;
        self.store.set_value(
            Self::COMMAND_KEY_PATH,
            None,
            &format!("{} --shell-send \"%1\"", quoted),
        )
    }

    pub fn disable(&self) -> Result<(), StartupError> {
        self.store.delete_sub_key_tree(Self::MENU_KEY_PATH)
    }

    pub fn apply(&self, enabled: bool, executable_path: &str) -> Result<(), StartupError> {
        if enabled {
            self.enable(executable_path)
        } else {
            self.disable()
        }
    }
}

impl ContextMenuManager<WindowsRegistryContextMenuStore> {
    pub fn create_windows() -> Self {
        Self::new(WindowsRegistryContextMenuStore::default())
    }
}

/// In-memory context-menu store for offline tests.
#[derive(Debug, Default)]
pub struct MemoryContextMenuStore {
    sub_keys: RefCell<std::collections::HashSet<String>>,
    values: RefCell<HashMap<String, String>>,
}

impl MemoryContextMenuStore {
    const SEPARATOR: char = '\u{1f}';

    fn key(sub_key: &str, value_name: Option<&str>) -> String {
        format!(
            "{}{}{}",
            sub_key,
            Self::SEPARATOR,
            value_name.unwrap_or("")
        )
    }
}

impl ContextMenuStore for MemoryContextMenuStore {
    fn sub_key_exists(&self, sub_key: &str) -> Result<bool, StartupError> {
        if self
            .sub_keys
            .borrow()
            .iter()
            .any(|k| k.eq_ignore_ascii_case(sub_key))
        {
            return Ok(true);
        }
        let prefix = format!("{}{}", sub_key, Self::SEPARATOR);
        Ok(self
            .values
            .borrow()
            .keys()
            .any(|k| k.to_lowercase().starts_with(&prefix.to_lowercase())))
    }

    fn get_value(&self, sub_key: &str, value_name: Option<&str>) -> Result<Option<String>, StartupError> {
        let key = Self::key(sub_key, value_name);
        let values = self.values.borrow();
        for (k, v) in values.iter() {
            if k.eq_ignore_ascii_case(&key) {
                return Ok(Some(v.clone()));
            }
        }
        Ok(None)
    }

    fn set_value(
        &self,
        sub_key: &str,
        value_name: Option<&str>,
        value: &str,
    ) -> Result<(), StartupError> {
        self.sub_keys.borrow_mut().insert(sub_key.to_string());
        self.values
            .borrow_mut()
            .insert(Self::key(sub_key, value_name), value.to_string());
        Ok(())
    }

    fn delete_sub_key_tree(&self, sub_key: &str) -> Result<(), StartupError> {
        let lower = sub_key.to_lowercase();
        let slash_prefix = format!("{}\\", lower);
        self.sub_keys.borrow_mut().retain(|key| {
            let k = key.to_lowercase();
            !(k == lower || k.starts_with(&slash_prefix))
        });
        let sep_prefix = format!("{}{}", lower, Self::SEPARATOR);
        self.values.borrow_mut().retain(|key, _| {
            let k = key.to_lowercase();
            !(k.starts_with(&sep_prefix) || k.starts_with(&slash_prefix))
        });
        Ok(())
    }
}

#[cfg(not(windows))]
pub struct WindowsRegistryContextMenuStore;

#[cfg(not(windows))]
impl Default for WindowsRegistryContextMenuStore {
    fn default() -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl ContextMenuStore for WindowsRegistryContextMenuStore {
    fn sub_key_exists(&self, sub_key: &str) -> Result<bool, StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        Ok(false)
    }
    fn get_value(&self, sub_key: &str, _value_name: Option<&str>) -> Result<Option<String>, StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        Ok(None)
    }
    fn set_value(
        &self,
        sub_key: &str,
        _value_name: Option<&str>,
        _value: &str,
    ) -> Result<(), StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        Err(StartupError::PlatformNotSupported(
            "Explorer context-menu registration is only available on Windows.".to_string(),
        ))
    }
    fn delete_sub_key_tree(&self, sub_key: &str) -> Result<(), StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
pub struct WindowsRegistryContextMenuStore {
    pub root_key: windows::Win32::System::Registry::HKEY,
}

#[cfg(windows)]
impl Default for WindowsRegistryContextMenuStore {
    fn default() -> Self {
        Self {
            root_key: win_registry::hkcu(),
        }
    }
}

#[cfg(windows)]
impl WindowsRegistryContextMenuStore {
    pub fn with_root(root_key: windows::Win32::System::Registry::HKEY) -> Self {
        Self { root_key }
    }
}

#[cfg(windows)]
impl ContextMenuStore for WindowsRegistryContextMenuStore {
    fn sub_key_exists(&self, sub_key: &str) -> Result<bool, StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        Ok(win_registry::open_key(self.root_key, sub_key, false)?.is_some())
    }

    fn get_value(&self, sub_key: &str, value_name: Option<&str>) -> Result<Option<String>, StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        let key = match win_registry::open_key(self.root_key, sub_key, false)? {
            Some(k) => k,
            None => return Ok(None),
        };
        win_registry::query_string(&key, value_name.unwrap_or(""))
    }

    fn set_value(
        &self,
        sub_key: &str,
        value_name: Option<&str>,
        value: &str,
    ) -> Result<(), StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        let key = win_registry::create_key(self.root_key, sub_key).map_err(|e| match e {
            StartupError::Io(_) => StartupError::InvalidOperation(
                "Unable to open the HKCU Classes shell registry key.".to_string(),
            ),
            other => other,
        })?;
        win_registry::set_string(&key, value_name.unwrap_or(""), value)
    }

    fn delete_sub_key_tree(&self, sub_key: &str) -> Result<(), StartupError> {
        if sub_key.trim().is_empty() {
            return Err(StartupError::InvalidArgument(
                "subKey must not be blank".to_string(),
            ));
        }
        win_registry::delete_tree(self.root_key, sub_key)
    }
}
