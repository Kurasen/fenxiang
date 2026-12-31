//! Adaptive BLE advertising backend selector.
//!
//! Mirrors `Fenxiang.Radio/AdaptiveBleAdvertiser.cs`: tries the AOSP
//! multi-advertising HCI backend first, then the Intel extended-advertising
//! backend, and finally the WinRT BLE backend. Fallback diagnostics contain
//! only backend names and failure reasons.

use std::sync::Mutex;

use fenxiang_core::protocol::ble_adv::BleAdvertisementConfig;

use crate::ble_advertiser::{BleAdvertiser, WinRtBleAdvertiser};
use crate::error::{RadioError, RadioFailureReason};
use crate::intel_hci::IntelHciAdvertiser;
use crate::multi_adv_hci::MultiAdvHciAdvertiser;

/// Ordered backend attempts used by the adaptive selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BleBackendKind {
    MultiAdvHci,
    IntelHci,
    WinRt,
}

impl BleBackendKind {
    pub fn name(&self) -> &'static str {
        match self {
            BleBackendKind::MultiAdvHci => "multi_adv_hci",
            BleBackendKind::IntelHci => "intel_hci",
            BleBackendKind::WinRt => "winrt_ble",
        }
    }
}

pub fn backend_attempt_order() -> [BleBackendKind; 3] {
    [
        BleBackendKind::MultiAdvHci,
        BleBackendKind::IntelHci,
        BleBackendKind::WinRt,
    ]
}

/// True when a failure from the multi-adv HCI backend is eligible for fallback.
pub fn fallback_allowed(current: BleBackendKind, reason: RadioFailureReason) -> bool {
    match current {
        BleBackendKind::MultiAdvHci => matches!(
            reason,
            RadioFailureReason::IoctlFailed
                | RadioFailureReason::BluetoothUnavailable
                | RadioFailureReason::AccessDenied
        ),
        BleBackendKind::IntelHci => matches!(
            reason,
            RadioFailureReason::IntelDriverNotFound
                | RadioFailureReason::IoctlFailed
                | RadioFailureReason::AccessDenied
        ),
        BleBackendKind::WinRt => false,
    }
}

/// Formats a redacted fallback diagnostic (`backend:reason` joined by `;`).
pub fn format_fallback_diagnostic(entries: &[(BleBackendKind, RadioFailureReason)]) -> String {
    entries
        .iter()
        .map(|(backend, reason)| format!("{}:{}", backend.name(), reason))
        .collect::<Vec<_>>()
        .join(";")
}

enum ActiveBackend {
    MultiAdv(MultiAdvHciAdvertiser),
    Intel(IntelHciAdvertiser),
    WinRt(WinRtBleAdvertiser),
}

impl ActiveBackend {
    fn as_trait(&self) -> &dyn BleAdvertiser {
        match self {
            ActiveBackend::MultiAdv(b) => b,
            ActiveBackend::Intel(b) => b,
            ActiveBackend::WinRt(b) => b,
        }
    }

    fn as_trait_mut(&mut self) -> &mut dyn BleAdvertiser {
        match self {
            ActiveBackend::MultiAdv(b) => b,
            ActiveBackend::Intel(b) => b,
            ActiveBackend::WinRt(b) => b,
        }
    }
}

struct AdaptiveState {
    active: Option<ActiveBackend>,
    disposed: bool,
    last_fallback_reason: Option<String>,
}

/// Chooses the advertising backend at start time.
pub struct AdaptiveBleAdvertiser {
    state: Mutex<AdaptiveState>,
}

impl Default for AdaptiveBleAdvertiser {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveBleAdvertiser {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AdaptiveState {
                active: None,
                disposed: false,
                last_fallback_reason: None,
            }),
        }
    }

    /// The backend currently in effect, or `"none"` when stopped.
    pub fn backend_name(&self) -> &'static str {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.active.as_ref().map(|a| a.as_trait().backend_name()))
            .unwrap_or("none")
    }

    /// Redacted fallback diagnostics collected during the most recent Start.
    pub fn last_fallback_reason(&self) -> Option<String> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.last_fallback_reason.clone())
    }

    pub fn is_running(&self) -> bool {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.active.as_ref().map(|a| a.as_trait().is_running()))
            .unwrap_or(false)
    }

    pub fn start(&mut self, config: &BleAdvertisementConfig) -> Result<(), RadioError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| RadioError::bluetooth_unavailable("adaptive BLE state poisoned."))?;
        if state.disposed {
            return Err(RadioError::invalid_configuration(
                "AdaptiveBleAdvertiser was disposed.",
            ));
        }
        if state.active.is_some() {
            return Err(RadioError::invalid_configuration(
                "BLE advertising is already running.",
            ));
        }

        state.last_fallback_reason = None;
        let mut fallbacks: Vec<(BleBackendKind, RadioFailureReason)> = Vec::new();

        let mut multi_adv = MultiAdvHciAdvertiser::new();
        match multi_adv.start(config) {
            Ok(()) => {
                state.active = Some(ActiveBackend::MultiAdv(multi_adv));
                return Ok(());
            }
            Err(err) if fallback_allowed(BleBackendKind::MultiAdvHci, err.reason()) => {
                fallbacks.push((BleBackendKind::MultiAdvHci, err.reason()));
                state.last_fallback_reason = Some(format_fallback_diagnostic(&fallbacks));
                drop(multi_adv);
            }
            Err(err) => {
                drop(multi_adv);
                return Err(err);
            }
        }

        let mut intel = IntelHciAdvertiser::new();
        match intel.start(config) {
            Ok(()) => {
                state.active = Some(ActiveBackend::Intel(intel));
                return Ok(());
            }
            Err(err) if fallback_allowed(BleBackendKind::IntelHci, err.reason()) => {
                fallbacks.push((BleBackendKind::IntelHci, err.reason()));
                state.last_fallback_reason = Some(format_fallback_diagnostic(&fallbacks));
                drop(intel);
            }
            Err(err) => {
                drop(intel);
                return Err(err);
            }
        }

        let mut winrt = WinRtBleAdvertiser::new();
        if let Err(err) = winrt.start(config) {
            drop(winrt);
            return Err(err);
        }
        state.active = Some(ActiveBackend::WinRt(winrt));
        Ok(())
    }

    pub fn try_keepalive(&mut self) -> bool {
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(_) => return false,
        };
        match state.active.as_mut() {
            Some(active) => active.as_trait_mut().try_keepalive(),
            None => false,
        }
    }

    pub fn stop(&mut self) {
        let active = match self.state.lock() {
            Ok(mut state) => state.active.take(),
            Err(_) => None,
        };
        if let Some(mut active) = active {
            active.as_trait_mut().stop();
        }
    }

    pub fn dispose(&mut self) {
        let active = match self.state.lock() {
            Ok(mut state) => {
                if state.disposed {
                    return;
                }
                state.disposed = true;
                state.active.take()
            }
            Err(_) => None,
        };
        if let Some(mut active) = active {
            let _ = active.as_trait_mut().stop();
        }
    }
}

impl Drop for AdaptiveBleAdvertiser {
    fn drop(&mut self) {
        self.dispose();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_order_is_multi_adv_intel_winrt() {
        assert_eq!(
            backend_attempt_order(),
            [
                BleBackendKind::MultiAdvHci,
                BleBackendKind::IntelHci,
                BleBackendKind::WinRt
            ]
        );
    }

    #[test]
    fn fallback_reason_matrix_matches_csharp() {
        use RadioFailureReason::*;
        for reason in [IoctlFailed, BluetoothUnavailable, AccessDenied] {
            assert!(fallback_allowed(BleBackendKind::MultiAdvHci, reason));
        }
        assert!(!fallback_allowed(
            BleBackendKind::MultiAdvHci,
            IntelDriverNotFound
        ));
        assert!(!fallback_allowed(BleBackendKind::MultiAdvHci, Timeout));

        for reason in [IntelDriverNotFound, IoctlFailed, AccessDenied] {
            assert!(fallback_allowed(BleBackendKind::IntelHci, reason));
        }
        assert!(!fallback_allowed(
            BleBackendKind::IntelHci,
            BluetoothUnavailable
        ));
        assert!(!fallback_allowed(BleBackendKind::WinRt, IoctlFailed));
    }

    #[test]
    fn fallback_diagnostic_is_redacted_and_ordered() {
        let text = format_fallback_diagnostic(&[
            (BleBackendKind::MultiAdvHci, RadioFailureReason::IoctlFailed),
            (
                BleBackendKind::IntelHci,
                RadioFailureReason::IntelDriverNotFound,
            ),
        ]);
        assert_eq!(text, "multi_adv_hci:IoctlFailed;intel_hci:IntelDriverNotFound");
    }

    #[test]
    fn initial_state_reports_none() {
        let advertiser = AdaptiveBleAdvertiser::new();
        assert_eq!(advertiser.backend_name(), "none");
        assert!(!advertiser.is_running());
        assert!(advertiser.last_fallback_reason().is_none());
    }
}
