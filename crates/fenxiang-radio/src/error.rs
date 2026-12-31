//! Radio-layer failure model mirroring `Fenxiang.Radio/RadioException.cs`.

use std::fmt;

/// Actionable radio failure classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RadioFailureReason {
    /// The supplied advertisement or GO configuration is invalid.
    InvalidConfiguration,
    /// No local Bluetooth adapter or usable local address exists.
    BluetoothUnavailable,
    /// No Intel Bluetooth radio (manufacturer id 2) was found.
    IntelDriverNotFound,
    /// The process lacks the Windows privilege required by the driver.
    AccessDenied,
    /// The vendor IOCTL failed or the controller rejected a command.
    IoctlFailed,
    /// The Wi-Fi Direct publisher could not reach the requested GO state.
    WifiDirectFailed,
    /// The requested radio start-up budget elapsed.
    Timeout,
}

impl RadioFailureReason {
    /// Stable name matching the C# enum `ToString()` output.
    pub fn as_str(&self) -> &'static str {
        match self {
            RadioFailureReason::InvalidConfiguration => "InvalidConfiguration",
            RadioFailureReason::BluetoothUnavailable => "BluetoothUnavailable",
            RadioFailureReason::IntelDriverNotFound => "IntelDriverNotFound",
            RadioFailureReason::AccessDenied => "AccessDenied",
            RadioFailureReason::IoctlFailed => "IoctlFailed",
            RadioFailureReason::WifiDirectFailed => "WifiDirectFailed",
            RadioFailureReason::Timeout => "Timeout",
        }
    }
}

impl fmt::Display for RadioFailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Radio-layer error with a machine-readable reason and optional native code.
///
/// Messages never contain a Bluetooth address, Wi-Fi Direct credential, or
/// file-system path, mirroring the privacy contract of `RadioException`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RadioError {
    reason: RadioFailureReason,
    message: String,
    native_error_code: i32,
}

impl RadioError {
    pub fn new(reason: RadioFailureReason, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
            native_error_code: 0,
        }
    }

    pub fn with_native(
        reason: RadioFailureReason,
        message: impl Into<String>,
        native_error_code: i32,
    ) -> Self {
        Self {
            reason,
            message: message.into(),
            native_error_code,
        }
    }

    pub fn invalid_configuration(message: impl Into<String>) -> Self {
        Self::new(RadioFailureReason::InvalidConfiguration, message)
    }

    pub fn bluetooth_unavailable(message: impl Into<String>) -> Self {
        Self::new(RadioFailureReason::BluetoothUnavailable, message)
    }

    pub fn access_denied(message: impl Into<String>, native_error_code: i32) -> Self {
        Self::with_native(
            RadioFailureReason::AccessDenied,
            message,
            native_error_code,
        )
    }

    pub fn ioctl_failed(message: impl Into<String>, native_error_code: i32) -> Self {
        Self::with_native(
            RadioFailureReason::IoctlFailed,
            message,
            native_error_code,
        )
    }

    pub fn wifi_direct_failed(message: impl Into<String>) -> Self {
        Self::new(RadioFailureReason::WifiDirectFailed, message)
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(RadioFailureReason::Timeout, message)
    }

    pub fn reason(&self) -> RadioFailureReason {
        self.reason
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    pub fn native_error_code(&self) -> i32 {
        self.native_error_code
    }
}

impl fmt::Display for RadioError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RadioError {}

/// Formats an exception/error description with the same privacy-safe shape as
/// the C# `Describe(ex)` helper: type name plus HRESULT.
pub(crate) fn describe_hresult(type_name: &str, hresult: u32) -> String {
    format!("{}, HRESULT 0x{:08x}", type_name, hresult)
}
