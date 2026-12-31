//! Port of `Fenxiang.App/UI/NativeToastNotifier.cs`.
//!
//! Displays native Windows 10/11 Action Center toast notifications via WinRT
//! `ToastNotificationManager`. Registers the unpackaged `Fenxiang.App`
//! AppUserModelId machine-wide (HKLM) or per-user (HKCU) best-effort and uses
//! protocol activation (`file:///...`) so clicking the toast or its action
//! button opens the target folder in Explorer without a resident process.

use crate::startup_log;
use std::fs;
use std::path::Path;
use std::time::Duration;

pub const APP_USER_MODEL_ID: &str = "Fenxiang.App";
pub const APP_DISPLAY_NAME: &str = "Fenxiang";

pub struct NativeToastNotifier;

impl NativeToastNotifier {
    /// Escapes a value for XML text/attribute content.
    pub fn escape_xml(value: &str) -> String {
        let mut out = String::with_capacity(value.len());
        for ch in value.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                other => out.push(other),
            }
        }
        out
    }

    /// Builds the ToastGeneric XML payload, optionally with protocol
    /// activation and an "open folder" action.
    pub fn build_toast_xml(title: &str, body: &str, open_directory: Option<&str>) -> String {
        let safe_title = Self::escape_xml(if title.trim().is_empty() {
            APP_DISPLAY_NAME
        } else {
            title
        });
        let safe_body = Self::escape_xml(body);

        let folder_uri = open_directory.and_then(resolve_existing_path_uri);

        let mut xml = String::with_capacity(512);
        if let Some(uri) = &folder_uri {
            let safe_uri = Self::escape_xml(uri);
            xml.push_str("<toast activationType=\"protocol\" launch=\"");
            xml.push_str(&safe_uri);
            xml.push_str("\">");
        } else {
            xml.push_str("<toast>");
        }

        xml.push_str("<visual><binding template=\"ToastGeneric\">");
        xml.push_str("<text>");
        xml.push_str(&safe_title);
        xml.push_str("</text>");
        if !safe_body.is_empty() {
            xml.push_str("<text>");
            xml.push_str(&safe_body);
            xml.push_str("</text>");
        }
        xml.push_str("</binding></visual>");

        if let Some(uri) = &folder_uri {
            let safe_uri = Self::escape_xml(uri);
            xml.push_str("<actions>");
            xml.push_str("<action content=\"打开文件夹\" activationType=\"protocol\" arguments=\"");
            xml.push_str(&safe_uri);
            xml.push_str("\" />");
            xml.push_str("</actions>");
        }

        xml.push_str("</toast>");
        xml
    }

    /// Best-effort machine-wide registration called by the background service.
    pub fn ensure_machine_aumid_registered(shared_data_dir: &str) {
        #[cfg(windows)]
        {
            let icon_path = ensure_toast_icon_path(shared_data_dir);
            let _ = register_aumid(
                windows::Win32::System::Registry::HKEY_LOCAL_MACHINE,
                icon_path.as_deref(),
            );
        }
        #[cfg(not(windows))]
        {
            let _ = shared_data_dir;
        }
    }

    /// Shows one native toast. Returns false on any failure so the caller can
    /// degrade gracefully.
    pub fn try_show(
        title: &str,
        body: &str,
        open_directory: Option<&str>,
        persistent: bool,
    ) -> bool {
        #[cfg(windows)]
        {
            try_show_windows(title, body, open_directory, persistent)
        }
        #[cfg(not(windows))]
        {
            let _ = (title, body, open_directory, persistent);
            StartupLogProxy::write("native_toast_err:PlatformNotSupported:0x80004005");
            append_toast_log("native_toast_err:PlatformNotSupported:0x80004005");
            false
        }
    }
}

struct StartupLogProxy;
impl StartupLogProxy {
    fn write(tag: &str) {
        startup_log::write(tag);
    }
}

fn append_toast_log(message: &str) {
    let line = format!("{} {}\n", startup_log::utc_now_iso(), message);
    let path = std::env::temp_dir().join("fenxiang-toast.log");
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
        use std::io::Write;
        let _ = file.write_all(line.as_bytes());
    }
}

fn resolve_existing_path_uri(open_directory: &str) -> Option<String> {
    if open_directory.trim().is_empty() {
        return None;
    }
    let full = std::path::absolute(Path::new(open_directory)).ok()?;
    if full.is_dir() || full.is_file() {
        Some(path_to_file_uri(&full))
    } else {
        None
    }
}

fn path_to_file_uri(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let mut encoded = String::with_capacity(normalized.len() + 16);
    for byte in normalized.as_bytes() {
        let is_unreserved = byte.is_ascii_alphanumeric()
            || matches!(*byte, b'-' | b'.' | b'_' | b'~' | b'/' | b':');
        if is_unreserved {
            encoded.push(*byte as char);
        } else {
            encoded.push_str(&format!("%{:02X}", byte));
        }
    }
    if encoded.starts_with("//") {
        format!("file:{}", encoded)
    } else if encoded.starts_with('/') {
        format!("file://{}", encoded)
    } else {
        format!("file:///{}", encoded)
    }
}

fn ensure_toast_icon_path(target_dir: &str) -> Option<String> {
    if target_dir.trim().is_empty() {
        return None;
    }
    let directory = Path::new(target_dir);
    let _ = fs::create_dir_all(directory);
    let png_path = directory.join("toast-icon.png");
    if let Ok(meta) = fs::metadata(&png_path) {
        if meta.len() > 0 {
            return Some(png_path.to_string_lossy().into_owned());
        }
    }
    let ico_path = directory.join("app.ico");
    if let Ok(meta) = fs::metadata(&ico_path) {
        if meta.len() > 0 {
            return Some(ico_path.to_string_lossy().into_owned());
        }
    }
    None
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::sync::{Arc, Condvar, Mutex};
    use windows::core::{PCWSTR, HSTRING};
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::Foundation::TypedEventHandler;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
        KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};
    use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
    use windows::UI::Notifications::{
        ToastFailedEventArgs, ToastNotification, ToastNotificationManager,
    };

    pub(super) fn register_aumid(root: HKEY, icon_path: Option<&str>) -> Result<(), u32> {
        let subkey = format!("Software\\Classes\\AppUserModelId\\{}", APP_USER_MODEL_ID);
        let key = create_key_tree(root, &subkey)?;
        set_string(&key, "DisplayName", APP_DISPLAY_NAME)?;
        set_string(&key, "IconBackgroundColor", "FF1F1F1F")?;
        set_dword(&key, "ShowInSettings", 1)?;
        if let Some(icon) = icon_path {
            if !icon.is_empty() && Path::new(icon).exists() {
                set_string(&key, "IconUri", icon)?;
            }
        }
        Ok(())
    }

    struct RegKey(HKEY);

    impl Drop for RegKey {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn create_key_tree(root: HKEY, subkey: &str) -> Result<RegKey, u32> {
        let mut current_root = root;
        let mut current_holder: Option<RegKey> = None;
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
            if code != ERROR_SUCCESS {
                return Err(code.0);
            }
            let key = RegKey(result);
            current_root = key.0;
            current_holder = Some(key);
        }
        current_holder.ok_or(5)
    }

    fn set_string(key: &RegKey, value_name: &str, value: &str) -> Result<(), u32> {
        let name = wide(value_name);
        let data_wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let mut bytes = Vec::with_capacity(data_wide.len() * 2);
        for unit in data_wide {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        let code = unsafe {
            RegSetValueExW(
                key.0,
                PCWSTR(name.as_ptr()),
                None,
                REG_SZ,
                Some(&bytes),
            )
        };
        if code == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(code.0)
        }
    }

    fn set_dword(key: &RegKey, value_name: &str, value: u32) -> Result<(), u32> {
        let name = wide(value_name);
        let bytes = value.to_le_bytes().to_vec();
        let code = unsafe {
            RegSetValueExW(
                key.0,
                PCWSTR(name.as_ptr()),
                None,
                REG_DWORD,
                Some(&bytes),
            )
        };
        if code == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(code.0)
        }
    }

    /// RAII guard for the WinRT/COM apartment initialized for one toast call.
    struct ComApartment {
        uninitialize: bool,
    }

    impl ComApartment {
        fn init() -> Self {
            match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
                Ok(()) => Self {
                    uninitialize: true,
                },
                Err(_) => Self {
                    uninitialize: false,
                },
            }
        }
    }

    impl Drop for ComApartment {
        fn drop(&mut self) {
            if self.uninitialize {
                unsafe {
                    RoUninitialize();
                }
            }
        }
    }

    fn set_current_process_aumid() {
        let app_id = HSTRING::from(APP_USER_MODEL_ID);
        unsafe {
            let _ = SetCurrentProcessExplicitAppUserModelID(PCWSTR::from_raw(app_id.as_ptr()));
        }
    }

    enum ToastOutcome {
        Shown,
        Failed(i32),
    }

    fn show_toast(xml_text: &str) -> windows::core::Result<ToastOutcome> {
        let doc = XmlDocument::new()?;
        doc.LoadXml(&HSTRING::from(xml_text))?;
        let toast = ToastNotification::CreateToastNotification(&doc)?;

        let failed_state: Arc<(Mutex<Option<i32>>, Condvar)> =
            Arc::new((Mutex::new(None), Condvar::new()));
        let state_for_handler = Arc::clone(&failed_state);
        let handler = TypedEventHandler::<
            ToastNotification,
            ToastFailedEventArgs,
        >::new(move |_sender, args| {
            if let Ok(args) = args.ok() {
                if let Ok(code) = args.ErrorCode() {
                    if let Ok(mut slot) = state_for_handler.0.lock() {
                        *slot = Some(code.0);
                    }
                }
            }
            state_for_handler.1.notify_all();
            Ok(())
        });

        let token = toast.Failed(&handler)?;
        let notifier =
            ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_USER_MODEL_ID))?;
        let show_result = notifier.Show(&toast);

        let outcome = if show_result.is_err() {
            let _ = toast.RemoveFailed(token);
            return show_result.map(|_| ToastOutcome::Shown);
        } else {
            let (lock, condvar) = &*failed_state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _) = condvar
                .wait_timeout(guard, Duration::from_millis(250))
                .unwrap_or_else(|e| e.into_inner());
            match *guard {
                Some(hr) => ToastOutcome::Failed(hr),
                None => ToastOutcome::Shown,
            }
        };
        let _ = toast.RemoveFailed(token);
        Ok(outcome)
    }

    pub(super) fn try_show_windows(
        title: &str,
        body: &str,
        open_directory: Option<&str>,
        persistent: bool,
    ) -> bool {
        let _apartment = ComApartment::init();
        set_current_process_aumid();

        let local_dir = Path::new(&std::env::var("LOCALAPPDATA").unwrap_or_default())
            .join("Fenxiang");
        let icon_path = ensure_toast_icon_path(&local_dir.to_string_lossy());
        let _ = register_aumid(HKEY_CURRENT_USER, icon_path.as_deref());

        let xml_text = NativeToastNotifier::build_toast_xml(title, body, open_directory);
        match show_toast(&xml_text) {
            Ok(ToastOutcome::Shown) => {
                let tag = if persistent {
                    "native_toast_ok:persistent"
                } else {
                    "native_toast_ok"
                };
                startup_log::write(tag);
                append_toast_log(tag);
                true
            }
            Ok(ToastOutcome::Failed(hr)) => {
                let tag = format!("native_toast_failed:ToastFailed:0x{:08X}", hr as u32);
                startup_log::write(&tag);
                append_toast_log(&tag);
                false
            }
            Err(err) => {
                let tag = format!(
                    "native_toast_err:Error:0x{:08X}",
                    err.code().0 as u32
                );
                startup_log::write(&tag);
                append_toast_log(&tag);
                false
            }
        }
    }
}

#[cfg(windows)]
use windows_impl::{register_aumid, try_show_windows};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "fenxiang-toast-{}-{}-{}",
            tag,
            std::process::id(),
            unique
        ))
    }

    #[test]
    fn toast_xml_escapes_special_characters() {
        let title = "A & <B> \"quoted\" 'single'";
        let body = "line <1> & <2>\nnext";
        let xml = NativeToastNotifier::build_toast_xml(title, body, None);

        assert!(xml.starts_with("<toast>"));
        assert!(!xml.contains("activationType"));
        assert!(xml.contains("<text>A &amp; &lt;B&gt; &quot;quoted&quot; &apos;single&apos;</text>"));
        assert!(xml.contains("<text>line &lt;1&gt; &amp; &lt;2&gt;\nnext</text>"));
        assert!(xml.contains("<binding template=\"ToastGeneric\">"));
        assert!(xml.ends_with("</toast>"));
    }

    #[test]
    fn toast_xml_defaults_empty_title_to_app_name() {
        let xml = NativeToastNotifier::build_toast_xml("   ", "hello", None);
        assert!(xml.contains("<text>Fenxiang</text>"));
        assert!(xml.contains("<text>hello</text>"));
        assert!(!xml.contains("<actions>"));
    }

    #[test]
    fn toast_xml_uses_file_protocol_activation_for_existing_directory() {
        let dir = unique_temp_dir("dir with space");
        fs::create_dir_all(&dir).unwrap();

        let xml = NativeToastNotifier::build_toast_xml(
            "Title",
            "Body",
            Some(dir.to_string_lossy().as_ref()),
        );
        assert!(xml.starts_with("<toast activationType=\"protocol\" launch=\"file:///"));
        assert!(xml.contains("%20"));
        assert!(xml.contains("<actions>"));
        assert!(xml.contains("content=\"打开文件夹\""));
        assert!(xml.contains("activationType=\"protocol\" arguments=\"file:///"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn toast_xml_ignores_missing_directory() {
        let dir = unique_temp_dir("missing");
        let xml = NativeToastNotifier::build_toast_xml(
            "Title",
            "Body",
            Some(dir.to_string_lossy().as_ref()),
        );
        assert!(xml.starts_with("<toast>"));
        assert!(!xml.contains("launch="));
        assert!(!xml.contains("<actions>"));
    }

    #[test]
    fn escape_xml_handles_all_five_entities() {
        assert_eq!(
            NativeToastNotifier::escape_xml("&<>\"' plain"),
            "&amp;&lt;&gt;&quot;&apos; plain"
        );
    }
}
