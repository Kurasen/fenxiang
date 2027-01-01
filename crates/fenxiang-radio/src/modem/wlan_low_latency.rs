// SPDX-License-Identifier: MIT
// Native Wi-Fi low-latency guard: enables media streaming mode and suppresses
// background off-channel scans while communication sharing is active.
//
// Port of `Fenxiang.Radio/Modem/WlanLowLatencyGuard.cs` (MIT, independent
// clean-room implementation). The WLAN client handle is owned by a `Drop`
// newtype and dropping the guard restores the prior media-streaming and
// background-scan settings.

use std::ffi::c_void;
use std::ptr;
use std::sync::Mutex;

use windows::core::GUID;
use windows::Win32::NetworkManagement::WiFi::{
    WlanQueryInterface, WlanSetInterface, WLAN_INTF_OPCODE,
};

use super::{
    is_wifi_direct_description, wide_slice_to_string, WlanHandle, WlanInterfaceList, WlanMemory,
};

const WLAN_CLIENT_VERSION_VISTA: u32 = 2;
const WLAN_INTERFACE_STATE_CONNECTED: i32 = 1;
const WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED: i32 = 2;
const WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE: i32 = 3;

const EMPTY_GUID: GUID = GUID {
    data1: 0,
    data2: 0,
    data3: 0,
    data4: [0; 8],
};

struct GuardState {
    handle: Option<WlanHandle>,
    interface_guid: GUID,
    disposed: bool,
}

/// Holds an open `wlanapi.dll` client handle for the duration of an active
/// communication-sharing session so Windows keeps media streaming mode enabled
/// and periodic background off-channel Wi-Fi scans paused, preventing 200ms+
/// latency spikes on the P2P link. Dropping restores the prior settings.
pub struct WlanLowLatencyGuard {
    state: Mutex<GuardState>,
    media_streaming_enabled: bool,
    background_scan_disabled: bool,
}

impl WlanLowLatencyGuard {
    fn new(
        handle: WlanHandle,
        interface_guid: GUID,
        media_streaming_enabled: bool,
        background_scan_disabled: bool,
    ) -> Self {
        Self {
            state: Mutex::new(GuardState {
                handle: Some(handle),
                interface_guid,
                disposed: false,
            }),
            media_streaming_enabled,
            background_scan_disabled,
        }
    }

    /// True when `wlan_intf_opcode_media_streaming_mode` was enabled by this guard.
    pub fn media_streaming_enabled(&self) -> bool {
        self.media_streaming_enabled
    }

    /// True when `wlan_intf_opcode_background_scan_enabled` was paused by this guard.
    pub fn background_scan_disabled(&self) -> bool {
        self.background_scan_disabled
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, GuardState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Attempts to enable media streaming mode and disable background scanning
    /// on the currently connected physical WLAN adapter. Returns `None` if
    /// unavailable.
    pub fn try_acquire(trace: Option<&dyn Fn(&str)>) -> Option<Self> {
        let handle = WlanHandle::open(WLAN_CLIENT_VERSION_VISTA).ok()?;
        let list = WlanInterfaceList::enumerate(&handle)?;

        let mut candidates = Vec::with_capacity(list.count());
        for index in 0..list.count() {
            let Some(info) = list.get(index) else {
                continue;
            };
            candidates.push(InterfaceCandidate {
                guid: info.InterfaceGuid,
                description: wide_slice_to_string(&info.strInterfaceDescription),
                state: info.isState.0,
            });
        }

        let target_guid = select_target(&candidates)?;

        let stream_on = 1i32;
        let media_streaming_enabled = unsafe {
            WlanSetInterface(
                handle.raw(),
                &target_guid,
                WLAN_INTF_OPCODE(WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE),
                std::mem::size_of::<i32>() as u32,
                &stream_on as *const i32 as *const c_void,
                None,
            )
        } == 0;

        let mut background_scan_disabled = false;
        let bg_scan_was_enabled = query_int32_opcode(
            &handle,
            &target_guid,
            WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED,
        );
        if matches!(bg_scan_was_enabled, Some(v) if v > 0) {
            let bg_off = 0i32;
            background_scan_disabled = unsafe {
                WlanSetInterface(
                    handle.raw(),
                    &target_guid,
                    WLAN_INTF_OPCODE(WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED),
                    std::mem::size_of::<i32>() as u32,
                    &bg_off as *const i32 as *const c_void,
                    None,
                )
            } == 0;
        }

        if let Some(callback) = trace {
            callback(&format_low_latency_trace(
                media_streaming_enabled,
                background_scan_disabled,
            ));
        }

        if !media_streaming_enabled && !background_scan_disabled {
            return None;
        }

        Some(Self::new(
            handle,
            target_guid,
            media_streaming_enabled,
            background_scan_disabled,
        ))
    }

    /// Best-effort startup recovery for WLAN low-latency flags left behind by
    /// an abnormally terminated session. Enumerates every non-Wi-Fi-Direct
    /// physical WLAN adapter and resets media streaming mode to `0` and
    /// background scanning to `1`. Returns the number of adapters restored.
    pub fn restore_defaults_on_startup(trace: Option<&dyn Fn(&str)>) -> usize {
        let Ok(handle) = WlanHandle::open(WLAN_CLIENT_VERSION_VISTA) else {
            return 0;
        };
        let Some(list) = WlanInterfaceList::enumerate(&handle) else {
            return 0;
        };

        let mut restored = 0usize;
        for index in 0..list.count() {
            let Some(info) = list.get(index) else {
                continue;
            };
            let description = wide_slice_to_string(&info.strInterfaceDescription);
            if should_skip_interface(&description) {
                continue;
            }
            let guid = info.InterfaceGuid;
            if is_empty_guid(&guid) {
                continue;
            }

            let media_streaming = query_int32_opcode(
                &handle,
                &guid,
                WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE,
            );
            let background_scan = query_int32_opcode(
                &handle,
                &guid,
                WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED,
            );

            let mut applied = false;
            for (opcode, value) in restore_defaults_requests(media_streaming, background_scan) {
                let data = value;
                let ok = unsafe {
                    WlanSetInterface(
                        handle.raw(),
                        &guid,
                        WLAN_INTF_OPCODE(opcode),
                        std::mem::size_of::<i32>() as u32,
                        &data as *const i32 as *const c_void,
                        None,
                    )
                } == 0;
                if ok {
                    applied = true;
                }
            }
            if applied {
                restored += 1;
            }
        }

        if restored > 0 {
            if let Some(callback) = trace {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    callback(&format_restored_trace(restored));
                }));
            }
        }
        restored
    }

    /// Restores the prior WLAN settings and releases the native client handle.
    /// Idempotent; also invoked on `Drop`.
    pub fn dispose(&self) {
        let (handle, guid) = {
            let mut state = self.lock_state();
            if state.disposed {
                return;
            }
            state.disposed = true;
            let handle = state.handle.take();
            let guid = state.interface_guid;
            state.interface_guid = EMPTY_GUID;
            (handle, guid)
        };

        let Some(handle) = handle else {
            return;
        };

        if !is_empty_guid(&guid) {
            for (opcode, value) in restore_requests(
                self.media_streaming_enabled,
                self.background_scan_disabled,
            ) {
                let data = value;
                let _ = unsafe {
                    WlanSetInterface(
                        handle.raw(),
                        &guid,
                        WLAN_INTF_OPCODE(opcode),
                        std::mem::size_of::<i32>() as u32,
                        &data as *const i32 as *const c_void,
                        None,
                    )
                };
            }
        }

        // Dropping the owned handle closes it via `WlanHandle::drop`.
        drop(handle);
    }
}

impl Drop for WlanLowLatencyGuard {
    fn drop(&mut self) {
        self.dispose();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InterfaceCandidate {
    guid: GUID,
    description: String,
    state: i32,
}

fn is_empty_guid(guid: &GUID) -> bool {
    guid.data1 == EMPTY_GUID.data1
        && guid.data2 == EMPTY_GUID.data2
        && guid.data3 == EMPTY_GUID.data3
        && guid.data4 == EMPTY_GUID.data4
}

fn should_skip_interface(description: &str) -> bool {
    !description.trim().is_empty() && is_wifi_direct_description(description)
}

fn select_target(candidates: &[InterfaceCandidate]) -> Option<GUID> {
    for candidate in candidates {
        if should_skip_interface(&candidate.description) {
            continue;
        }
        if candidate.state == WLAN_INTERFACE_STATE_CONNECTED {
            if !is_empty_guid(&candidate.guid) {
                return Some(candidate.guid);
            }
        }
    }
    None
}

fn format_low_latency_trace(media_streaming_enabled: bool, background_scan_disabled: bool) -> String {
    format!(
        "modem_wlan_low_latency:stream={},bgscan_off={}",
        media_streaming_enabled as i32, background_scan_disabled as i32
    )
}

fn restore_requests(
    media_streaming_enabled: bool,
    background_scan_disabled: bool,
) -> Vec<(i32, i32)> {
    let mut requests = Vec::new();
    if media_streaming_enabled {
        requests.push((WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE, 0));
    }
    if background_scan_disabled {
        requests.push((WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED, 1));
    }
    requests
}

fn format_restored_trace(count: usize) -> String {
    format!("modem_wlan_low_latency_restored:count={}", count)
}

/// Decides which WLAN settings must be reset on startup. Media streaming
/// mode is only reset when it is currently enabled (`> 0`); background scan
/// is only re-enabled when it is currently disabled (`== 0`).
fn restore_defaults_requests(
    media_streaming: Option<i32>,
    background_scan: Option<i32>,
) -> Vec<(i32, i32)> {
    let mut requests = Vec::new();
    if matches!(media_streaming, Some(value) if value > 0) {
        requests.push((WLAN_INTF_OPCODE_MEDIA_STREAMING_MODE, 0));
    }
    if matches!(background_scan, Some(value) if value == 0) {
        requests.push((WLAN_INTF_OPCODE_BACKGROUND_SCAN_ENABLED, 1));
    }
    requests
}

fn query_int32_opcode(handle: &WlanHandle, guid: &GUID, opcode: i32) -> Option<i32> {
    let mut data_size = 0u32;
    let mut data_ptr: *mut c_void = ptr::null_mut();
    let err = unsafe {
        WlanQueryInterface(
            handle.raw(),
            guid,
            WLAN_INTF_OPCODE(opcode),
            None,
            &mut data_size,
            &mut data_ptr,
            None,
        )
    };
    let memory = WlanMemory::new(data_ptr)?;
    if err != 0 || data_size < std::mem::size_of::<i32>() as u32 {
        return None;
    }
    Some(unsafe { ptr::read_unaligned(memory.ptr() as *const i32) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guid(data1: u32) -> GUID {
        GUID {
            data1,
            data2: 0x200a,
            data3: 0x11e0,
            data4: [0xac, 0x64, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66],
        }
    }

    #[test]
    fn selection_skips_wifi_direct_and_disconnected_adapters() {
        let candidates = vec![
            InterfaceCandidate {
                guid: guid(1),
                description: "Microsoft Wi-Fi Direct Virtual Adapter".to_string(),
                state: WLAN_INTERFACE_STATE_CONNECTED,
            },
            InterfaceCandidate {
                guid: guid(2),
                description: "Intel(R) Wi-Fi 6E AX211".to_string(),
                state: 4,
            },
            InterfaceCandidate {
                guid: guid(3),
                description: "Intel(R) Wi-Fi 6E AX211".to_string(),
                state: WLAN_INTERFACE_STATE_CONNECTED,
            },
            InterfaceCandidate {
                guid: guid(4),
                description: "Realtek Wi-Fi".to_string(),
                state: WLAN_INTERFACE_STATE_CONNECTED,
            },
        ];
        assert_eq!(select_target(&candidates), Some(guid(3)));
        assert_eq!(select_target(&[]), None);
        assert_eq!(
            select_target(&[InterfaceCandidate {
                guid: guid(9),
                description: "Disconnected".to_string(),
                state: 4,
            }]),
            None
        );
    }

    #[test]
    fn blank_description_is_not_treated_as_wifi_direct() {
        assert!(!should_skip_interface("   "));
        assert!(!should_skip_interface("Physical Wi-Fi"));
        assert!(should_skip_interface("Microsoft Wi-Fi Direct Virtual Adapter"));
        assert!(should_skip_interface("wi-fi direct"));
    }

    #[test]
    fn empty_guid_is_detected() {
        assert!(is_empty_guid(&EMPTY_GUID));
        assert!(!is_empty_guid(&guid(7)));
    }

    #[test]
    fn trace_line_matches_reference_format() {
        assert_eq!(
            format_low_latency_trace(true, true),
            "modem_wlan_low_latency:stream=1,bgscan_off=1"
        );
        assert_eq!(
            format_low_latency_trace(true, false),
            "modem_wlan_low_latency:stream=1,bgscan_off=0"
        );
        assert_eq!(
            format_low_latency_trace(false, false),
            "modem_wlan_low_latency:stream=0,bgscan_off=0"
        );
    }

    #[test]
    fn restore_requests_only_undo_what_was_changed() {
        assert!(restore_requests(false, false).is_empty());
        assert_eq!(restore_requests(true, false), vec![(3, 0)]);
        assert_eq!(restore_requests(false, true), vec![(2, 1)]);
        assert_eq!(restore_requests(true, true), vec![(3, 0), (2, 1)]);
    }

    #[test]
    fn startup_restore_requests_cover_flag_decision_matrix() {
        assert!(restore_defaults_requests(Some(0), Some(1)).is_empty());
        assert!(restore_defaults_requests(None, None).is_empty());
        assert_eq!(restore_defaults_requests(Some(1), Some(1)), vec![(3, 0)]);
        assert_eq!(restore_defaults_requests(Some(0), Some(0)), vec![(2, 1)]);
        assert_eq!(
            restore_defaults_requests(Some(1), Some(0)),
            vec![(3, 0), (2, 1)]
        );
        assert_eq!(
            restore_defaults_requests(None, Some(0)),
            vec![(2, 1)]
        );
        assert!(restore_defaults_requests(None, Some(1)).is_empty());
    }

    #[test]
    fn startup_restore_trace_is_redacted_and_counts_adapters() {
        assert_eq!(
            format_restored_trace(2),
            "modem_wlan_low_latency_restored:count=2"
        );
        assert_eq!(
            format_restored_trace(0),
            "modem_wlan_low_latency_restored:count=0"
        );
    }

    #[test]
    fn guard_dispose_is_idempotent_without_native_handle() {
        let guard = WlanLowLatencyGuard {
            state: Mutex::new(GuardState {
                handle: None,
                interface_guid: guid(5),
                disposed: false,
            }),
            media_streaming_enabled: true,
            background_scan_disabled: false,
        };
        assert!(guard.media_streaming_enabled());
        assert!(!guard.background_scan_disabled());
        guard.dispose();
        guard.dispose();
        assert!(guard.lock_state().disposed);
    }
}
