//! Stage 3B modem transport, WLAN Wi-Fi Direct GC/GO, route and low-latency
//! ports of `Fenxiang.Radio/Modem/`.
//!
//! Every native handle and WLAN allocation is owned by a `Drop` wrapper so
//! temporary profiles, low-latency settings, routes and sockets are always
//! restored or released. Credentials and MAC addresses are redacted from
//! `Debug`/`Display` output and error messages.

pub mod rfcomm_client;
pub mod route_manager;
pub mod wifi_direct_gc;
pub mod wifi_direct_go;
pub mod wlan_low_latency;

use std::ffi::c_void;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use windows::core::GUID;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WiFi::{
    WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WLAN_INTERFACE_INFO,
    WLAN_INTERFACE_INFO_LIST,
};

/// Minimal cooperative cancellation token shared by the async modem APIs.
#[derive(Clone, Default)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

#[derive(Default)]
struct CancelInner {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::SeqCst) {
            self.inner.notify.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            // Register before re-checking so a concurrent `cancel` between
            // the check and `await` cannot be lost.
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Marker error returned when a [`CancelToken`] was cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancelled;

/// Sleeps for `duration`, returning early with [`Cancelled`] when `cancel`
/// fires first.
pub(crate) async fn sleep_cancellable(
    duration: Duration,
    cancel: Option<&CancelToken>,
) -> Result<(), Cancelled> {
    if let Some(token) = cancel {
        if token.is_cancelled() {
            return Err(Cancelled);
        }
        tokio::select! {
            _ = tokio::time::sleep(duration) => Ok(()),
            _ = token.cancelled() => Err(Cancelled),
        }
    } else {
        tokio::time::sleep(duration).await;
        Ok(())
    }
}

pub(crate) fn check_cancel(cancel: Option<&CancelToken>) -> Result<(), Cancelled> {
    if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
        Err(Cancelled)
    } else {
        Ok(())
    }
}

/// Owns a `WLAN_HANDLE` returned by `WlanOpenHandle`; closes it on `Drop`.
pub(crate) struct WlanHandle {
    handle: HANDLE,
}

// The WLAN client handle is an opaque kernel object; the C# reference uses it
// across awaits on a single logical session as well.
unsafe impl Send for WlanHandle {}

impl WlanHandle {
    pub(crate) fn open(client_version: u32) -> Result<Self, u32> {
        let mut negotiated_version = 0u32;
        let mut handle = HANDLE::default();
        let err = unsafe {
            WlanOpenHandle(
                client_version,
                None,
                &mut negotiated_version,
                &mut handle as *mut HANDLE,
            )
        };
        if err != 0 || handle.0.is_null() {
            return Err(err);
        }
        Ok(Self { handle })
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for WlanHandle {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            unsafe {
                let _ = WlanCloseHandle(self.handle, None);
            }
        }
    }
}

/// Owns a block allocated by `wlanapi.dll`; always released through
/// `WlanFreeMemory` on `Drop`.
pub(crate) struct WlanMemory {
    ptr: *mut c_void,
}

impl WlanMemory {
    pub(crate) fn new(ptr: *mut c_void) -> Option<Self> {
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }

    pub(crate) fn ptr(&self) -> *mut c_void {
        self.ptr
    }

    pub(crate) fn cast<T>(&self) -> *const T {
        self.ptr.cast()
    }
}

impl Drop for WlanMemory {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                WlanFreeMemory(self.ptr as *const c_void);
            }
        }
    }
}

/// Owned `WLAN_INTERFACE_INFO_LIST` memory wrapper.
pub(crate) struct WlanInterfaceList {
    memory: WlanMemory,
}

impl WlanInterfaceList {
    pub(crate) fn enumerate(handle: &WlanHandle) -> Option<Self> {
        let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        let err = unsafe { WlanEnumInterfaces(handle.raw(), None, &mut list) };
        if err != 0 {
            return None;
        }
        let memory = WlanMemory::new(list as *mut c_void)?;
        Some(Self { memory })
    }

    pub(crate) fn count(&self) -> usize {
        let list = self.memory.cast::<WLAN_INTERFACE_INFO_LIST>();
        unsafe { (*list).dwNumberOfItems as usize }
    }

    pub(crate) fn get(&self, index: usize) -> Option<&WLAN_INTERFACE_INFO> {
        if index >= self.count() {
            return None;
        }
        let base = self.memory.ptr() as *const u8;
        let header_size = std::mem::size_of::<u32>() * 2;
        let item_size = std::mem::size_of::<WLAN_INTERFACE_INFO>();
        let offset = header_size.checked_add(index.checked_mul(item_size)?)?;
        unsafe { Some(&*(base.add(offset) as *const WLAN_INTERFACE_INFO)) }
    }
}

/// Converts a UTF-16 slice (fixed-size native WCHAR array) into a Rust string,
/// stopping at the first NUL like `Marshal.PtrToStringUni`.
pub(crate) fn wide_slice_to_string(units: &[u16]) -> String {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Converts a NUL-terminated UTF-16 pointer into a Rust string.
pub(crate) fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 32_768 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }
}

/// Encodes `value` as a NUL-terminated UTF-16 buffer for `PCWSTR` APIs.
pub(crate) fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Formats six MAC bytes as lowercase colon-separated hex, matching
/// `string.Join(':', mac6.Select(b => b.ToString("x2")))`.
pub(crate) fn format_mac6(mac6: &[u8; 6]) -> String {
    let parts: Vec<String> = mac6.iter().map(|b| format!("{:02x}", b)).collect();
    parts.join(":")
}

/// `SecurityElement.Escape` equivalent: escapes `&`, `<`, `>`, `"` and `'`.
pub(crate) fn escape_xml(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Uppercase hex encoding of UTF-8 bytes, matching `Convert.ToHexString`.
pub(crate) fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Removes embedded double quotes and trims surrounding whitespace, matching
/// `value.Replace("\"", string.Empty, StringComparison.Ordinal).Trim()`.
pub(crate) fn escape_netsh_arg(value: &str) -> String {
    value.replace('"', "").trim().to_string()
}

pub(crate) struct ToolOutput {
    pub success: bool,
    pub stdout: String,
}

/// Runs an external Windows tool with a raw argument string (equivalent to
/// `ProcessStartInfo.Arguments`), no window, piped stdout and a hard timeout.
pub(crate) fn try_run_tool(file_name: &str, arguments: &str, timeout: Duration) -> ToolOutput {
    use std::os::windows::process::CommandExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut command = Command::new(file_name);
    command
        .raw_arg(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(_) => {
            return ToolOutput {
                success: false,
                stdout: String::new(),
            }
        }
    };

    let stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut collected = String::new();
        if let Some(mut pipe) = stdout_pipe {
            let mut bytes = Vec::new();
            if pipe.read_to_end(&mut bytes).is_ok() {
                collected = String::from_utf8_lossy(&bytes).into_owned();
            }
        }
        collected
    });

    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = reader.join().unwrap_or_default();
                return ToolOutput {
                    success: status.success(),
                    stdout,
                };
            }
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let pid = child.id();
                    let _ = Command::new("taskkill.exe")
                        .args(["/PID", &pid.to_string(), "/T", "/F"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return ToolOutput {
                        success: false,
                        stdout: String::new(),
                    };
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return ToolOutput {
                    success: false,
                    stdout: String::new(),
                };
            }
        }
    }
}

/// Returns true when `description` is non-blank and contains the
/// case-insensitive `"Wi-Fi Direct"` marker used to skip virtual P2P adapters.
pub(crate) fn is_wifi_direct_description(description: &str) -> bool {
    !description.trim().is_empty()
        && description.to_ascii_lowercase().contains("wi-fi direct")
}

/// Returns true when a 48-bit Bluetooth address is nonzero and fits in 48 bits.
pub(crate) fn is_valid_bt_mac48(bt_mac48: u64) -> bool {
    bt_mac48 != 0 && bt_mac48 <= 0x0000_FFFF_FFFF_FFFF
}

/// Parses a GUID from the adapter-name string `"{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}"`.
pub(crate) fn parse_adapter_guid(text: &str) -> Option<GUID> {
    let trimmed = text.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);
    let parts: Vec<&str> = inner.split('-').collect();
    if parts.len() != 5 {
        return None;
    }
    let lengths = [8usize, 4, 4, 4, 12];
    for (part, expected) in parts.iter().zip(lengths.iter()) {
        if part.len() != *expected || !part.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
    }
    let data1 = u32::from_str_radix(parts[0], 16).ok()?;
    let data2 = u16::from_str_radix(parts[1], 16).ok()?;
    let data3 = u16::from_str_radix(parts[2], 16).ok()?;
    let mut data4 = [0u8; 8];
    for i in 0..2 {
        data4[i] = u8::from_str_radix(&parts[3][i * 2..i * 2 + 2], 16).ok()?;
    }
    for i in 0..6 {
        data4[2 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(GUID {
        data1,
        data2,
        data3,
        data4,
    })
}

pub(crate) fn read_pstr(ptr: *const u8) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    unsafe {
        while len < 32_768 && *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_matches_security_element_escape() {
        assert_eq!(
            escape_xml("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
        assert_eq!(escape_xml("plain"), "plain");
        assert_eq!(escape_xml(""), "");
    }

    #[test]
    fn mac_formatter_is_lowercase_colon_separated() {
        let mac = [0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F];
        let text = format_mac6(&mac);
        assert_eq!(text, ["0a", "1b", "2c", "3d", "4e", "5f"].join(":"));
    }

    #[test]
    fn guidance_parsing_matches_mixed_case_and_braces() {
        let guid = parse_adapter_guid("{8ce255c0-200a-11e0-ac64-0800200c9a66}").unwrap();
        assert_eq!(guid.data1, 0x8ce255c0);
        assert_eq!(guid.data2, 0x200a);
        assert_eq!(guid.data3, 0x11e0);
        assert_eq!(guid.data4, [0xac, 0x64, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66]);
        assert!(parse_adapter_guid("not-a-guid").is_none());
        assert!(parse_adapter_guid("{8ce255c0-200a-11e0-ac64-0800200c9a6g}").is_none());
    }

    #[test]
    fn wi_fi_direct_description_is_case_insensitive_and_blank_safe() {
        assert!(is_wifi_direct_description("Microsoft Wi-Fi Direct Virtual Adapter"));
        assert!(is_wifi_direct_description("wi-fi direct"));
        assert!(!is_wifi_direct_description("   "));
        assert!(!is_wifi_direct_description("Intel(R) Wi-Fi 6E AX211"));
    }
}
