// SPDX-License-Identifier: MIT
// Clean-room Classic BT Insecure RFCOMM client (BrManagerInsecure) via Winsock AF_BTH.
//
// Port of `Fenxiang.Radio/Modem/BluetoothRfcommClient.cs` (MIT, independent
// clean-room implementation of the HarmonyOS SoftBus BR SPP listener).

use std::mem::size_of;
use std::sync::Mutex;
use std::time::Duration;

use windows::core::GUID;
use windows::Devices::Bluetooth::BluetoothAdapter;
use windows::Win32::Networking::WinSock::{WSACleanup, WSADATA, WSAStartup};

use crate::error::{RadioError, RadioFailureReason};
use crate::init_winrt;

use super::{format_mac6, is_valid_bt_mac48, CancelToken};

/// Standard OpenHarmony SoftBus BR SPP service UUID.
pub const SOFTBUS_BR_SPP_UUID: GUID = GUID {
    data1: 0x8ce255c0,
    data2: 0x200a,
    data3: 0x11e0,
    data4: [0xac, 0x64, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66],
};

const AF_BTH: i32 = 32;
const SOCK_STREAM: i32 = 1;
const BTHPROTO_RFCOMM: i32 = 3;
const SOL_RFCOMM: i32 = 3;
const SO_BTH_AUTHENTICATE: i32 = 0x8000_0001u32 as i32;
const SO_BTH_ENCRYPT: i32 = 2;
const INVALID_SOCKET: usize = !0usize;

#[repr(C, packed(1))]
#[derive(Clone, Copy)]
struct SockAddrBth {
    address_family: u16,
    bt_addr: u64,
    service_class_id: GUID,
    port: u32,
}

#[link(name = "ws2_32")]
extern "system" {
    fn socket(af: i32, socket_type: i32, protocol: i32) -> usize;
    fn setsockopt(
        s: usize,
        level: i32,
        optname: i32,
        optval: *const i32,
        optlen: i32,
    ) -> i32;
    fn connect(s: usize, name: *const SockAddrBth, namelen: i32) -> i32;
    fn send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32;
    fn recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32;
    fn closesocket(s: usize) -> i32;
    fn WSAGetLastError() -> i32;
}

struct OwnedSocket(usize);

impl OwnedSocket {
    fn handle(&self) -> usize {
        self.0
    }
}

impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if self.0 != INVALID_SOCKET {
            unsafe {
                let _ = closesocket(self.0);
            }
        }
    }
}

struct WsaSession;

impl WsaSession {
    fn new() -> Result<Self, i32> {
        let mut data: WSADATA = unsafe { std::mem::zeroed() };
        let rc = unsafe { WSAStartup(0x0202, &mut data as *mut WSADATA) };
        if rc != 0 {
            Err(rc)
        } else {
            Ok(Self)
        }
    }
}

impl Drop for WsaSession {
    fn drop(&mut self) {
        unsafe {
            let _ = WSACleanup();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RfcommError {
    ArgumentOutOfRange {
        param: &'static str,
        message: String,
    },
    Disposed,
    AlreadyConnected,
    Radio(RadioError),
    Cancelled,
    Io {
        message: String,
        wsa_error: i32,
    },
    EndOfStream {
        message: String,
        read: i32,
        wsa_error: i32,
    },
}

impl std::fmt::Display for RfcommError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RfcommError::ArgumentOutOfRange { message, .. } => f.write_str(message),
            RfcommError::Disposed => {
                f.write_str("Cannot access a disposed object: BluetoothRfcommClient.")
            }
            RfcommError::AlreadyConnected => {
                f.write_str("The RFCOMM client is already connected.")
            }
            RfcommError::Radio(err) => write!(f, "{}", err),
            RfcommError::Cancelled => f.write_str("The operation was canceled."),
            RfcommError::Io { message, .. }
            | RfcommError::EndOfStream { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for RfcommError {}

impl From<RadioError> for RfcommError {
    fn from(value: RadioError) -> Self {
        RfcommError::Radio(value)
    }
}

struct SocketState {
    socket: Option<OwnedSocket>,
    disposed: bool,
}

/// Opens an unauthenticated/unpaired Classic Bluetooth RFCOMM stream to
/// HarmonyOS `softbus_server`'s `BrManagerInsecure` listener.
pub struct BluetoothRfcommClient {
    state: Mutex<SocketState>,
}

impl Default for BluetoothRfcommClient {
    fn default() -> Self {
        Self::new()
    }
}

impl BluetoothRfcommClient {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(SocketState {
                socket: None,
                disposed: false,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, SocketState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True when a connected RFCOMM socket is currently held.
    pub fn is_connected(&self) -> bool {
        let state = self.lock_state();
        !state.disposed && state.socket.is_some()
    }

    /// Connects to the peer Classic Bluetooth address without requesting OS pairing.
    pub async fn connect(&self, bt_mac48: u64, timeout: Duration) -> Result<(), RfcommError> {
        self.connect_with_cancel(bt_mac48, timeout, None).await
    }

    /// Connect variant observing an optional cooperative cancellation token.
    pub async fn connect_with_cancel(
        &self,
        bt_mac48: u64,
        timeout: Duration,
        cancel: Option<&CancelToken>,
    ) -> Result<(), RfcommError> {
        if !is_valid_bt_mac48(bt_mac48) {
            return Err(RfcommError::ArgumentOutOfRange {
                param: "btMac48",
                message: "Bluetooth address must be a nonzero 48-bit value.".to_string(),
            });
        }
        if timeout.is_zero() {
            return Err(RfcommError::ArgumentOutOfRange {
                param: "timeout",
                message: "Timeout must be positive.".to_string(),
            });
        }

        // Ensure Winsock is initialized before invoking raw ws2_32 functions.
        let wsa = WsaSession::new().map_err(|code| {
            RfcommError::Radio(RadioError::with_native(
                RadioFailureReason::BluetoothUnavailable,
                format!("RFCOMM socket creation failed (WSA={}).", code),
                code,
            ))
        })?;

        let raw = unsafe { socket(AF_BTH, SOCK_STREAM, BTHPROTO_RFCOMM) };
        if raw == INVALID_SOCKET {
            let err = unsafe { WSAGetLastError() };
            return Err(RfcommError::Radio(RadioError::with_native(
                RadioFailureReason::BluetoothUnavailable,
                format!("RFCOMM socket creation failed (WSA={}).", err),
                err,
            )));
        }
        let sock = OwnedSocket(raw);

        {
            let mut state = self.lock_state();
            if state.disposed {
                drop(sock);
                return Err(RfcommError::Disposed);
            }
            if state.socket.is_some() {
                drop(sock);
                return Err(RfcommError::AlreadyConnected);
            }
            state.socket = Some(sock);
        }

        let zero = 0i32;
        unsafe {
            let _ = setsockopt(
                raw,
                SOL_RFCOMM,
                SO_BTH_AUTHENTICATE,
                &zero as *const i32,
                size_of::<i32>() as i32,
            );
            let _ = setsockopt(
                raw,
                SOL_RFCOMM,
                SO_BTH_ENCRYPT,
                &zero as *const i32,
                size_of::<i32>() as i32,
            );
        }

        let address = SockAddrBth {
            address_family: AF_BTH as u16,
            bt_addr: bt_mac48,
            service_class_id: SOFTBUS_BR_SPP_UUID,
            port: 0,
        };
        let addr_size = size_of::<SockAddrBth>() as i32;

        let join = tokio::task::spawn_blocking(move || {
            let rc = unsafe { connect(raw, &address as *const SockAddrBth, addr_size) };
            if rc == 0 {
                0
            } else {
                unsafe { WSAGetLastError() }
            }
        });
        tokio::pin!(join);

        async fn cancel_signal(cancel: Option<&CancelToken>) {
            match cancel {
                Some(token) => token.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        }

        enum Outcome {
            Done(Result<i32, tokio::task::JoinError>),
            Timeout,
            Cancelled,
        }

        let outcome = tokio::select! {
            res = &mut join => Outcome::Done(res),
            _ = tokio::time::sleep(timeout) => Outcome::Timeout,
            _ = cancel_signal(cancel) => Outcome::Cancelled,
        };

        match outcome {
            Outcome::Done(res) => {
                if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
                    self.close_socket_internal();
                    return Err(RfcommError::Cancelled);
                }
                let wsa_error = match res {
                    Ok(code) => code,
                    Err(_) => {
                        self.close_socket_internal();
                        return Err(RfcommError::Radio(RadioError::bluetooth_unavailable(
                            "RFCOMM connect task failed.",
                        )));
                    }
                };
                if wsa_error != 0 {
                    self.close_socket_internal();
                    return Err(RfcommError::Radio(RadioError::with_native(
                        RadioFailureReason::BluetoothUnavailable,
                        format!("RFCOMM connect failed (WSA={}).", wsa_error),
                        wsa_error,
                    )));
                }
                Ok(())
            }
            Outcome::Timeout => {
                self.close_socket_internal();
                let _ = (&mut join).await;
                if cancel.map(|c| c.is_cancelled()).unwrap_or(false) {
                    return Err(RfcommError::Cancelled);
                }
                Err(RfcommError::Radio(RadioError::timeout(
                    "RFCOMM connect timed out.",
                )))
            }
            Outcome::Cancelled => {
                self.close_socket_internal();
                let _ = (&mut join).await;
                Err(RfcommError::Cancelled)
            }
        }
        .inspect(|_| {
            drop(wsa);
        })
    }

    fn active_socket_handle(&self) -> Result<usize, RfcommError> {
        let state = self.lock_state();
        if state.disposed {
            return Err(RfcommError::Disposed);
        }
        match state.socket.as_ref() {
            Some(sock) => Ok(sock.handle()),
            None => Err(RfcommError::Disposed),
        }
    }

    /// Sends all bytes in `data` over the connected RFCOMM socket.
    pub fn send_all(&self, data: &[u8]) -> Result<(), RfcommError> {
        let sock = self.active_socket_handle()?;
        let mut total = 0usize;
        while total < data.len() {
            let remaining = data.len() - total;
            let chunk_len = remaining.min(i32::MAX as usize);
            let sent = unsafe { send(sock, data[total..].as_ptr(), chunk_len as i32, 0) };
            if sent <= 0 {
                let err = unsafe { WSAGetLastError() };
                return Err(RfcommError::Io {
                    message: format!("RFCOMM send failed (WSA={}).", err),
                    wsa_error: err,
                });
            }
            total += sent as usize;
        }
        Ok(())
    }

    /// Reads exactly `count` bytes from the RFCOMM stream.
    pub fn read_exact(&self, count: i32) -> Result<Vec<u8>, RfcommError> {
        if count < 0 {
            return Err(RfcommError::ArgumentOutOfRange {
                param: "count",
                message: "Count must be non-negative.".to_string(),
            });
        }
        if count == 0 {
            return Ok(Vec::new());
        }

        let sock = self.active_socket_handle()?;
        let count_usize = count as usize;
        let mut dst = vec![0u8; count_usize];
        let mut got = 0usize;
        let mut temp = vec![0u8; count_usize.min(4096)];

        while got < count_usize {
            let want = temp.len().min(count_usize - got);
            let n = unsafe { recv(sock, temp.as_mut_ptr(), want as i32, 0) };
            if n <= 0 {
                let err = unsafe { WSAGetLastError() };
                return Err(RfcommError::EndOfStream {
                    message: format!("RFCOMM closed (read={}, WSA={}).", n, err),
                    read: n,
                    wsa_error: err,
                });
            }
            let n_usize = n as usize;
            dst[got..got + n_usize].copy_from_slice(&temp[..n_usize]);
            got += n_usize;
        }

        Ok(dst)
    }

    /// Best-effort lookup of the local default Bluetooth adapter MAC address.
    pub async fn try_get_local_bluetooth_mac_async() -> String {
        let unknown = format_mac6(&[0u8; 6]);
        if init_winrt().is_err() {
            return unknown;
        }
        let adapter = match BluetoothAdapter::GetDefaultAsync() {
            Ok(op) => match op.await {
                Ok(a) => a,
                Err(_) => return unknown,
            },
            Err(_) => return unknown,
        };
        let address = match adapter.BluetoothAddress() {
            Ok(a) => a,
            Err(_) => return unknown,
        };
        if address == 0 {
            return unknown;
        }
        format_bt_address(address)
    }

    fn close_socket_internal(&self) {
        let to_close = {
            let mut state = self.lock_state();
            state.socket.take()
        };
        drop(to_close);
    }

    pub fn dispose(&self) {
        {
            let mut state = self.lock_state();
            if state.disposed {
                return;
            }
            state.disposed = true;
        }
        self.close_socket_internal();
    }
}

impl Drop for BluetoothRfcommClient {
    fn drop(&mut self) {
        self.dispose();
    }
}

pub(crate) fn format_bt_address(address: u64) -> String {
    let mac6 = [
        ((address >> 40) & 0xFF) as u8,
        ((address >> 32) & 0xFF) as u8,
        ((address >> 24) & 0xFF) as u8,
        ((address >> 16) & 0xFF) as u8,
        ((address >> 8) & 0xFF) as u8,
        (address & 0xFF) as u8,
    ];
    format_mac6(&mac6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn softbus_uuid_matches_string_form() {
        assert_eq!(SOFTBUS_BR_SPP_UUID.data1, 0x8ce255c0);
        assert_eq!(SOFTBUS_BR_SPP_UUID.data2, 0x200a);
        assert_eq!(SOFTBUS_BR_SPP_UUID.data3, 0x11e0);
        assert_eq!(
            SOFTBUS_BR_SPP_UUID.data4,
            [0xac, 0x64, 0x08, 0x00, 0x20, 0x0c, 0x9a, 0x66]
        );
    }

    #[test]
    fn sockaddr_bth_is_packed_to_thirty_bytes() {
        assert_eq!(size_of::<SockAddrBth>(), 30);
        assert_eq!(
            std::mem::align_of::<SockAddrBth>(),
            1,
            "C# declares LayoutKind.Sequential with Pack = 1"
        );
        let address = SockAddrBth {
            address_family: 32,
            bt_addr: 0x0011_2233_4455,
            service_class_id: SOFTBUS_BR_SPP_UUID,
            port: 0,
        };
        let address_family = address.address_family;
        let port = address.port;
        assert_eq!(address_family, 32);
        assert_eq!(port, 0);
    }

    #[test]
    fn socket_option_constants_match_csharp() {
        assert_eq!(AF_BTH, 32);
        assert_eq!(SOCK_STREAM, 1);
        assert_eq!(BTHPROTO_RFCOMM, 3);
        assert_eq!(SOL_RFCOMM, 3);
        assert_eq!(SO_BTH_AUTHENTICATE, 0x8000_0001u32 as i32);
        assert_eq!(SO_BTH_ENCRYPT, 2);
    }

    #[test]
    fn bt_address_formatting_is_lowercase_colon_hex() {
        let address = 0x0000_0A1B_2C3D_4E5Fu64;
        assert_eq!(
            format_bt_address(address),
            ["0a", "1b", "2c", "3d", "4e", "5f"].join(":")
        );
    }

    #[test]
    fn connect_argument_validation_rejects_zero_and_oversized_mac() {
        assert!(!is_valid_bt_mac48(0));
        assert!(!is_valid_bt_mac48(0x0001_0000_0000_0000));
        assert!(is_valid_bt_mac48(0x0000_FFFF_FFFF_FFFF));
    }
}
