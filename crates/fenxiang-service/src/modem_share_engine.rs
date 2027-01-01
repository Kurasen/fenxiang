// SPDX-License-Identifier: MIT
// Independent clean-room implementation of the communication-sharing engine
// (Mode B whole-machine direct internet, BR+P2P primary, LAN+P2P fallback).
// Port of `Fenxiang.App/Services/ModemShareEngine.cs`; no third-party code.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use fenxiang_core::ipc::ModemStatusSnapshot;
use fenxiang_core::lan::discovery_service::LanCoapDiscoveryService;
use fenxiang_core::modem::dmodem_protocol::{self, ModemCellularNetInfo, DEFAULT_MTU};
use fenxiang_core::modem::modem_crypto::{
    DmCryptoMgr, DmHash, HiChainPinClient, SoftBusModemCrypto,
};
use fenxiang_core::modem::softbus_modem_framing::{self, P2pGoOffer};
use fenxiang_core::modem::trust_store::{ModemTrustState, ModemTrustStore};
use fenxiang_core::modem::ModemError;
use fenxiang_radio::modem::rfcomm_client::{BluetoothRfcommClient, RfcommError};
use fenxiang_radio::modem::route_manager::WindowsModemRouteManager;
use fenxiang_radio::modem::wifi_direct_gc::{
    GcError, ModemGcInfo, ModemWifiDirectGcClient,
};
use fenxiang_radio::modem::wifi_direct_go::{GoError, ModemGoInfo, ModemWifiDirectGoHost};
use fenxiang_radio::modem::wlan_low_latency::WlanLowLatencyGuard;
use fenxiang_radio::modem::CancelToken as RadioCancelToken;
use rand::Rng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Notify;

use crate::{CancellationToken, ServiceEngineError};

pub const DEFAULT_AUTH_PORT: i32 = 39777;
const LOCAL_AUTH_PORT: i32 = 39778;
const LOCAL_SESSION_PORT: i32 = 40742;
const LOCAL_PROXY_PORT: i32 = 40743;
const LOCAL_P2P_AUTH_PORT: i32 = 40744;
const LOCAL_ACCESS_USER_SK_ID: i32 = 2;
const DM_VERSION: &str = "5.1.4";
const DEFAULT_PKG_NAME: &str = "dmodem";
const DEFAULT_ACCOUNT_ID: &str = "ohosAnonymousUid";
const DEFAULT_TOKEN_ID: i64 = 100001;
const DEFAULT_USER_ID: i32 = 100;
const GO_BIND_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);
const TDC_KEEPALIVE_TIME_SECS: u32 = 20;
const TDC_KEEPALIVE_INTERVAL_SECS: u32 = 5;
const TDC_KEEPALIVE_RETRIES: u32 = 4;

fn unknown_mac_address() -> String {
    let parts = ["00", "00", "00", "00", "00", "00"];
    parts.join(":")
}

fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

fn random_i32_range(start: i32, end: i32) -> i32 {
    rand::thread_rng().gen_range(start..end)
}

fn csharp_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

fn machine_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default()
}

fn now_utc() -> SystemTime {
    SystemTime::now()
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(text: &str) -> Result<Vec<u8>, ServiceEngineError> {
    let bytes = text.as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(ServiceEngineError::InvalidData(
            "Hex string has an odd length.".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, ServiceEngineError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ServiceEngineError::InvalidData(
            "The input is not a valid Hex string.".to_string(),
        )),
    }
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn base64_decode(text: &str) -> Result<Vec<u8>, ServiceEngineError> {
    let bytes: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if bytes.len() % 4 != 0 {
        return Err(ServiceEngineError::InvalidData(
            "Invalid Base64 length.".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let val = |b: u8| -> Result<u8, ServiceEngineError> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(ServiceEngineError::InvalidData(
                "Invalid Base64 character.".to_string(),
            )),
        }
    };
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&b| b == b'=').count();
        let vals = [
            if chunk[0] == b'=' { 0 } else { val(chunk[0])? },
            if chunk[1] == b'=' { 0 } else { val(chunk[1])? },
            if chunk[2] == b'=' { 0 } else { val(chunk[2])? },
            if chunk[3] == b'=' { 0 } else { val(chunk[3])? },
        ];
        let triple = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push(((triple >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if pad < 1 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn compute_sha256_lower_hex(text: &str) -> String {
    let hash = Sha256::digest(text.as_bytes());
    hex_lower(&hash)
}

// ---- JSON helpers preserving C# dictionary member order -------------------

enum J {
    S(String),
    I(i64),
    B(bool),
    Raw(String),
}

fn j_obj(items: Vec<(&str, J)>) -> String {
    let mut out = String::from("{");
    for (index, (key, value)) in items.into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string()));
        out.push(':');
        match value {
            J::S(s) => out.push_str(
                &serde_json::to_string(&s).unwrap_or_else(|_| "\"\"".to_string()),
            ),
            J::I(i) => out.push_str(&i.to_string()),
            J::B(b) => out.push_str(if b { "true" } else { "false" }),
            J::Raw(r) => out.push_str(&r),
        }
    }
    out.push('}');
    out
}

fn decode_null_trimmed_utf8(bytes: &[u8]) -> String {
    let mut len = bytes.len();
    while len > 0 && bytes[len - 1] == 0 {
        len -= 1;
    }
    String::from_utf8_lossy(&bytes[..len]).replace('\0', "")
}

fn try_get_json_string(json: &str, prop: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let object = value.as_object()?;
    let value = object.get(prop)?;
    match value {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn try_get_json_int32(json: &str, prop: &str) -> Option<i32> {
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let object = value.as_object()?;
    let value = object.get(prop)?;
    match value {
        serde_json::Value::Number(n) => n.as_i64().and_then(|v| i32::try_from(v).ok()),
        serde_json::Value::String(s) => s.trim().parse::<i32>().ok(),
        _ => None,
    }
}

fn try_get_msg_type(payload: &[u8]) -> Option<i32> {
    try_get_json_int32(&decode_null_trimmed_utf8(payload), "MSG_TYPE")
}

fn is_heartbeat(payload: &[u8]) -> bool {
    let text = decode_null_trimmed_utf8(payload);
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    let Some(object) = value.as_object() else {
        return false;
    };
    object.contains_key("session_heartbeat") && !object.contains_key("MSG_TYPE")
}

// ---- AES-256-GCM (explicit nonce for TDC channels) -------------------------

const GCM_TAG_LEN: usize = 16;

fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, ciphertext: &[u8]) -> [u8; 16] {
    let mut y: u128 = 0;
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y ^= u128::from_be_bytes(block);
        y = gf_mul(y, h);
    }
    let mut length_block = [0u8; 16];
    length_block[8..16].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    y ^= u128::from_be_bytes(length_block);
    y = gf_mul(y, h);
    y.to_be_bytes()
}

fn aes_ctr_xor(cipher: &Aes256, j0: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut counter = *j0;
    let mut output = Vec::with_capacity(input.len());
    for chunk in input.chunks(16) {
        let value = u32::from_be_bytes([
            counter[12],
            counter[13],
            counter[14],
            counter[15],
        ])
        .wrapping_add(1);
        counter[12..16].copy_from_slice(&value.to_be_bytes());
        let mut block = GenericArray::clone_from_slice(&counter);
        cipher.encrypt_block(&mut block);
        for (i, byte) in chunk.iter().enumerate() {
            output.push(byte ^ block[i]);
        }
    }
    output
}

fn aes256_gcm_encrypt_nonce(
    key: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, ServiceEngineError> {
    let cipher = Aes256::new_from_slice(key)
        .map_err(|_| ServiceEngineError::Argument("Key must be 32 bytes.".to_string()))?;
    let mut h_block = GenericArray::clone_from_slice(&[0u8; 16]);
    cipher.encrypt_block(&mut h_block);
    let h = u128::from_be_bytes(h_block.into());
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let ciphertext = aes_ctr_xor(&cipher, &j0, plaintext);
    let mut tag = ghash(h, &ciphertext);
    let mut s0 = GenericArray::clone_from_slice(&j0);
    cipher.encrypt_block(&mut s0);
    for i in 0..GCM_TAG_LEN {
        tag[i] ^= s0[i];
    }
    let mut out = ciphertext;
    out.extend_from_slice(&tag);
    Ok(out)
}

// ---- Single-assignment wait cell (TaskCompletionSource parity) -------------

struct WaitInner<T> {
    value: Mutex<Option<T>>,
    notify: Notify,
}

struct WaitCell<T> {
    inner: Arc<WaitInner<T>>,
}

impl<T> Clone for WaitCell<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: Clone> WaitCell<T> {
    fn new() -> Self {
        Self {
            inner: Arc::new(WaitInner {
                value: Mutex::new(None),
                notify: Notify::new(),
            }),
        }
    }

    fn try_set(&self, value: T) -> bool {
        {
            let mut guard = self.inner.value.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some() {
                return false;
            }
            *guard = Some(value);
        }
        self.inner.notify.notify_waiters();
        true
    }

    fn is_completed(&self) -> bool {
        self.inner
            .value
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    async fn wait(&self) -> T {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            // Register the waiter before checking the value so a concurrent
            // `try_set` between the check and `await` cannot be lost.
            notified.as_mut().enable();
            if let Some(value) = self
                .inner
                .value
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
            {
                return value;
            }
            notified.await;
        }
    }
}

async fn wait_with_timeout<T: Clone>(
    cell: &WaitCell<T>,
    timeout: Duration,
    ct: &CancellationToken,
) -> Result<Option<T>, ServiceEngineError> {
    if cell.is_completed() {
        return Ok(Some(cell.wait().await));
    }
    if ct.is_cancelled() {
        return Err(ServiceEngineError::Cancelled);
    }
    tokio::select! {
        value = cell.wait() => Ok(Some(value)),
        _ = tokio::time::sleep(timeout) => {
            if ct.is_cancelled() {
                Err(ServiceEngineError::Cancelled)
            } else if cell.is_completed() {
                Ok(Some(cell.wait().await))
            } else {
                Ok(None)
            }
        }
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

// ---- Resource group with cancellation ------------------------------------

struct RfcommDisposeGuard {
    client: Option<Arc<BluetoothRfcommClient>>,
}

impl RfcommDisposeGuard {
    fn new(client: Arc<BluetoothRfcommClient>) -> Self {
        Self {
            client: Some(client),
        }
    }

    fn disarm(&mut self) {
        self.client = None;
    }
}

impl Drop for RfcommDisposeGuard {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            client.dispose();
        }
    }
}

fn describe_error_for_trace(err: &ServiceEngineError) -> String {
    match err {
        ServiceEngineError::Radio(radio) => format!(
            "RadioException(reason={},native={})",
            radio.reason().as_str(),
            radio.native_error_code()
        ),
        other => other.type_name().to_string(),
    }
}

/// Configures best-effort TCP keepalive on an established modem socket,
/// mirroring `ModemShareEngine.cs:1750-1755` / `ModemShareEngine.cs:2985-2995`.
/// Errors are intentionally ignored so unusual adapters cannot break setup.
fn configure_modem_tcp_keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(TDC_KEEPALIVE_TIME_SECS as u64))
        .with_interval(Duration::from_secs(TDC_KEEPALIVE_INTERVAL_SECS as u64))
        .with_retries(TDC_KEEPALIVE_RETRIES);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

/// Preserves the numeric WinSock error code (never any address or port) so the
/// trace can distinguish a refused/reset connect from a timeout.
fn map_connect_io_error(err: io::Error) -> ServiceEngineError {
    match err.raw_os_error() {
        Some(code) => ServiceEngineError::Io(format!("wsa={}", code)),
        None => ServiceEngineError::from(err),
    }
}

/// Secret-free trace label for a failed modem TCP connect/open stage.
fn describe_connect_error_for_trace(err: &ServiceEngineError) -> String {
    match err {
        ServiceEngineError::Timeout(_) => "TimeoutException".to_string(),
        ServiceEngineError::Cancelled => "OperationCanceledException".to_string(),
        ServiceEngineError::Io(message) if message.starts_with("wsa=") => {
            format!("IOException,{}", message)
        }
        other => other.type_name().to_string(),
    }
}

struct BgGroup {
    cancel: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl BgGroup {
    fn new() -> Self {
        Self {
            cancel: CancellationToken::new(),
            tasks: Vec::new(),
        }
    }

    fn token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    fn push(&mut self, handle: tokio::task::JoinHandle<()>) {
        self.tasks.push(handle);
    }
}

impl Drop for BgGroup {
    fn drop(&mut self) {
        self.cancel.cancel();
        for handle in self.tasks.drain(..) {
            handle.abort();
        }
    }
}

// ---- Transport helpers ----------------------------------------------------

#[derive(Debug, Clone)]
struct ConnFrame {
    module: i32,
    seq: i64,
    flag: i32,
    payload: Vec<u8>,
}

#[derive(Debug, Clone)]
struct VerifyP2pReply {
    p2p_ip: Option<String>,
    p2p_port: i32,
    err_code: i32,
}

#[derive(Clone)]
struct RemoteCallbackSlot {
    inner: Arc<Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>,
}

impl RemoteCallbackSlot {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
        }
    }

    fn set(&self, callback: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.inner.lock().unwrap_or_else(|e| e.into_inner()) = callback;
    }

    fn invoke(&self) {
        let callback = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = callback {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cb()));
        }
    }
}

fn map_rfcomm_error(err: RfcommError) -> ServiceEngineError {
    match err {
        RfcommError::Radio(r) => ServiceEngineError::Radio(r),
        RfcommError::Cancelled => ServiceEngineError::Cancelled,
        RfcommError::Disposed => {
            ServiceEngineError::ObjectDisposed("The RFCOMM client is disposed.".to_string())
        }
        other => ServiceEngineError::Io(other.to_string()),
    }
}

fn map_go_error(err: GoError) -> ServiceEngineError {
    match err {
        GoError::Radio(r) => ServiceEngineError::Radio(r),
        GoError::Cancelled => ServiceEngineError::Cancelled,
        GoError::Disposed => {
            ServiceEngineError::ObjectDisposed("The Wi-Fi Direct GO host is disposed.".to_string())
        }
        other => ServiceEngineError::Internal(other.to_string()),
    }
}

fn map_gc_error(err: GcError) -> ServiceEngineError {
    match err {
        GcError::Radio(r) => ServiceEngineError::Radio(r),
        GcError::Cancelled => ServiceEngineError::Cancelled,
        GcError::Disposed => {
            ServiceEngineError::ObjectDisposed("The Wi-Fi Direct GC client is disposed.".to_string())
        }
        other => ServiceEngineError::Internal(other.to_string()),
    }
}

fn map_modem_error(err: ModemError) -> ServiceEngineError {
    match err {
        ModemError::Argument(m) | ModemError::ArgumentOutOfRange(m) => {
            ServiceEngineError::Argument(m)
        }
        ModemError::InvalidData(m) => ServiceEngineError::InvalidData(m),
        ModemError::InvalidOperation(m) => ServiceEngineError::InvalidOperation(m),
        ModemError::Cryptographic(m) => {
            ServiceEngineError::Protocol(fenxiang_core::protocol::ProtocolError::crypto(m))
        }
        ModemError::Io(m) => ServiceEngineError::Io(m),
    }
}

fn bridge_cancel(ct: &CancellationToken) -> (RadioCancelToken, tokio::task::JoinHandle<()>) {
    let token = RadioCancelToken::new();
    let token_clone = token.clone();
    let ct_clone = ct.clone();
    let handle = tokio::spawn(async move {
        ct_clone.cancelled().await;
        token_clone.cancel();
    });
    (token, handle)
}

async fn delay_ct(duration: Duration, ct: &CancellationToken) -> Result<(), ServiceEngineError> {
    tokio::select! {
        _ = tokio::time::sleep(duration) => Ok(()),
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

async fn send_conn_frame_writer<W: AsyncWrite + Unpin>(
    writer: &mut W,
    module: i32,
    seq: i64,
    flag: i32,
    payload: &[u8],
    ct: &CancellationToken,
) -> Result<(), ServiceEngineError> {
    let frame = softbus_modem_framing::pack_conn_frame(module, seq, flag, payload);
    tokio::select! {
        result = async {
            writer.write_all(&frame).await?;
            writer.flush().await?;
            Ok::<(), io::Error>(())
        } => result.map_err(ServiceEngineError::from),
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

async fn send_dm_msg<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: i64,
    body: String,
    ct: &CancellationToken,
) -> Result<(), ServiceEngineError> {
    send_conn_frame_writer(
        writer,
        softbus_modem_framing::MODULE_AUTH_MSG,
        seq,
        0,
        body.as_bytes(),
        ct,
    )
    .await
}

async fn read_conn_frame_timed<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Option<Duration>,
    ct: &CancellationToken,
) -> Option<ConnFrame> {
    if let Some(t) = timeout {
        if t.is_zero() {
            return None;
        }
    }
    let future = async {
        let mut header = vec![0u8; softbus_modem_framing::CONN_HEAD_SIZE];
        reader.read_exact(&mut header).await.ok()?;
        let h = softbus_modem_framing::try_unpack_conn_header(&header)?;
        let len = h.len as usize;
        if len > softbus_modem_framing::MAX_PACKET_SIZE as usize {
            return None;
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut payload).await.ok()?;
        }
        Some(ConnFrame {
            module: h.module,
            seq: h.seq,
            flag: h.flag,
            payload,
        })
    };
    let timed = async {
        match timeout {
            Some(t) => {
                if t.is_zero() {
                    None
                } else {
                    tokio::time::timeout(t, future).await.ok().flatten()
                }
            }
            None => future.await,
        }
    };
    tokio::select! {
        frame = timed => frame,
        _ = ct.cancelled() => None,
    }
}

async fn read_next_dm_msg<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
    ct: &CancellationToken,
) -> Option<ConnFrame> {
    let deadline = Instant::now() + timeout;
    while !ct.is_cancelled() && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let frame = read_conn_frame_timed(reader, Some(remaining), ct).await?;
        if is_heartbeat(&frame.payload) {
            continue;
        }
        return Some(frame);
    }
    None
}

fn describe_stream_close(error: &io::Error) -> String {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        "eof".to_string()
    } else if let Some(code) = error.raw_os_error() {
        format!("sock:{}", code)
    } else {
        "io_err".to_string()
    }
}

async fn read_conn_frame_detailed<R: AsyncRead + Unpin>(
    reader: &mut R,
    ct: &CancellationToken,
) -> (Option<ConnFrame>, Option<String>) {
    let mut header = vec![0u8; softbus_modem_framing::CONN_HEAD_SIZE];
    let read_header = tokio::select! {
        result = reader.read_exact(&mut header) => result,
        _ = ct.cancelled() => return (None, Some("canceled".to_string())),
    };
    if let Err(err) = read_header {
        return (None, Some(describe_stream_close(&err)));
    }
    let Some(h) = softbus_modem_framing::try_unpack_conn_header(&header) else {
        return (None, Some("bad_head".to_string()));
    };
    let len = h.len as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        let read_payload = tokio::select! {
            result = reader.read_exact(&mut payload) => result,
            _ = ct.cancelled() => return (None, Some("canceled".to_string())),
        };
        if let Err(err) = read_payload {
            return (None, Some(describe_stream_close(&err)));
        }
    }
    (
        Some(ConnFrame {
            module: h.module,
            seq: h.seq,
            flag: h.flag,
            payload,
        }),
        None,
    )
}

fn describe_br_close(error: &RfcommError) -> String {
    match error {
        RfcommError::Io { wsa_error, .. } | RfcommError::EndOfStream { wsa_error, .. } => {
            if *wsa_error != 0 {
                format!("IOException,wsa={}", wsa_error)
            } else {
                "IOException".to_string()
            }
        }
        RfcommError::Radio(r) => r.reason().as_str().to_string(),
        RfcommError::Cancelled => "OperationCanceledException".to_string(),
        RfcommError::Disposed => "ObjectDisposedException".to_string(),
        other => other.to_string(),
    }
}

// ---- TDC encrypted channel ------------------------------------------------

struct TdcChannel {
    read: tokio::sync::Mutex<Option<OwnedReadHalf>>,
    write: tokio::sync::Mutex<Option<OwnedWriteHalf>>,
    channel_key: Vec<u8>,
    channel_name: String,
    trace: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    tx_seq: AtomicI32,
    is_open: AtomicBool,
    last_read_close_reason: Mutex<Option<String>>,
}

enum TdcReadError {
    Eof,
    Cancelled,
    Io(Option<i32>),
}

impl TdcReadError {
    fn reason(&self) -> String {
        match self {
            TdcReadError::Eof => "eof".to_string(),
            TdcReadError::Cancelled => "canceled".to_string(),
            TdcReadError::Io(Some(code)) => format!("sock:{}", code),
            TdcReadError::Io(None) => "io_err".to_string(),
        }
    }
}

async fn read_exact_ct(
    reader: &mut OwnedReadHalf,
    buffer: &mut [u8],
    ct: &CancellationToken,
) -> Result<(), TdcReadError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let read = tokio::select! {
            result = reader.read(&mut buffer[offset..]) => result,
            _ = ct.cancelled() => return Err(TdcReadError::Cancelled),
        };
        match read {
            Ok(0) => return Err(TdcReadError::Eof),
            Ok(n) => offset += n,
            Err(err) => {
                if err.kind() == io::ErrorKind::UnexpectedEof {
                    return Err(TdcReadError::Eof);
                }
                return Err(TdcReadError::Io(err.raw_os_error()));
            }
        }
    }
    Ok(())
}

impl TdcChannel {
    fn trace_tag(&self, tag: &str) {
        if let Some(trace) = &self.trace {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| trace(tag)));
        }
    }

    fn is_open(&self) -> bool {
        self.is_open.load(Ordering::SeqCst)
    }

    fn last_read_close_reason(&self) -> Option<String> {
        self.last_read_close_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_async(
        lnn_session_key: &[u8],
        auth_seq: i32,
        local_uuid: &str,
        session_name: &str,
        channel_name: &str,
        target_ip: &str,
        target_port: i32,
        route_type: i32,
        open_flags: u32,
        local_bind_ip: Option<IpAddr>,
        trace: Option<Arc<dyn Fn(&str) + Send + Sync>>,
        ct: &CancellationToken,
    ) -> Option<Arc<TdcChannel>> {
        let mut stage = "bind";
        let result: Result<Option<Arc<TdcChannel>>, ServiceEngineError> = async {
            let socket = TcpSocket::new_v4().map_err(ServiceEngineError::from)?;
            if let Some(bind_ip) = local_bind_ip {
                socket
                    .bind(SocketAddr::new(bind_ip, 0))
                    .map_err(ServiceEngineError::from)?;
            }

            stage = "connect";
            let addr: SocketAddr = match target_ip.parse::<IpAddr>() {
                Ok(ip) => SocketAddr::new(ip, target_port as u16),
                Err(_) => {
                    return Err(ServiceEngineError::Argument(
                        "Target IP is invalid.".to_string(),
                    ))
                }
            };
            let stream = tokio::select! {
                result = tokio::time::timeout(Duration::from_secs(5), socket.connect(addr)) => {
                    match result {
                        Ok(res) => res.map_err(map_connect_io_error)?,
                        Err(_) => {
                            return Err(ServiceEngineError::Timeout(
                                "connect_timeout".to_string(),
                            ))
                        }
                    }
                }
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            };
            let _ = stream.set_nodelay(true);
            configure_modem_tcp_keepalive(&stream);

            stage = "write";
            let (mut reader, mut writer) = stream.into_split();
            let channel_key = random_bytes(32);
            let req_json = softbus_modem_framing::build_tdc_open_channel_json(
                session_name,
                local_uuid,
                &channel_key,
                route_type,
                DEFAULT_PKG_NAME,
            )
            .map_err(map_modem_error)?;
            let enc_req = SoftBusModemCrypto::encrypt_with_key_index(
                lnn_session_key,
                auth_seq,
                req_json.as_bytes(),
            )
            .map_err(map_modem_error)?;
            let pkt = softbus_modem_framing::pack_conn_frame(
                softbus_modem_framing::MODULE_SESSION,
                2,
                open_flags as i32,
                &enc_req,
            );
            send_raw_ct(&mut writer, &pkt, ct).await?;

            stage = "read_head";
            // Header and body share one 8-second read budget, matching the
            // reference (`ModemShareEngine.cs:3006-3020`).
            let read_deadline = Instant::now() + Duration::from_secs(8);
            let mut head = vec![0u8; softbus_modem_framing::CONN_HEAD_SIZE];
            let head_remaining = read_deadline.saturating_duration_since(Instant::now());
            if head_remaining.is_zero() {
                return Err(ServiceEngineError::Timeout("read_head_timeout".to_string()));
            }
            if read_exact_timeout_ct(&mut reader, &mut head, head_remaining, ct)
                .await
                .is_err()
            {
                return Err(if ct.is_cancelled() {
                    ServiceEngineError::Cancelled
                } else {
                    ServiceEngineError::Timeout("read_head_timeout".to_string())
                });
            }
            let Some(h) = softbus_modem_framing::try_unpack_conn_header(&head) else {
                if let Some(t) = &trace {
                    let _ = t("modem_tdc_fail:bad_header");
                }
                return Ok(None);
            };

            stage = "read_body";
            let len = h.len as usize;
            let mut enc_rsp = vec![0u8; len];
            if len > 0 {
                let body_remaining = read_deadline.saturating_duration_since(Instant::now());
                if body_remaining.is_zero() {
                    return Err(ServiceEngineError::Timeout("read_body_timeout".to_string()));
                }
                if read_exact_timeout_ct(&mut reader, &mut enc_rsp, body_remaining, ct)
                    .await
                    .is_err()
                {
                    return Err(if ct.is_cancelled() {
                        ServiceEngineError::Cancelled
                    } else {
                        ServiceEngineError::Timeout("read_body_timeout".to_string())
                    });
                }
            }
            let (plain_rsp, _) =
                SoftBusModemCrypto::decrypt_with_key_index(lnn_session_key, &enc_rsp)
                    .map_err(map_modem_error)?;
            let rsp_text = decode_null_trimmed_utf8(&plain_rsp);
            if let Some(err_code) = try_get_json_int32(&rsp_text, "ERR_CODE") {
                if err_code != 0 {
                    if let Some(t) = &trace {
                        let _ = t(&format!("modem_tdc_fail:err={}", err_code));
                    }
                    return Ok(None);
                }
            }

            Ok(Some(Arc::new(TdcChannel {
                read: tokio::sync::Mutex::new(Some(reader)),
                write: tokio::sync::Mutex::new(Some(writer)),
                channel_key,
                channel_name: channel_name.to_string(),
                trace: trace.clone(),
                tx_seq: AtomicI32::new(0),
                is_open: AtomicBool::new(true),
                last_read_close_reason: Mutex::new(None),
            })))
        }
        .await;

        match result {
            Ok(channel) => channel,
            Err(err) => {
                if let Some(t) = &trace {
                    let _ = t(&format!(
                        "modem_tdc_fail:{}:{}",
                        stage,
                        describe_connect_error_for_trace(&err)
                    ));
                }
                None
            }
        }
    }

    async fn send_bytes_async(
        &self,
        plain_payload: &[u8],
        ct: &CancellationToken,
    ) -> Result<(), ServiceEngineError> {
        let seq = self.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let mut iv = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut iv);
        iv[0..4].copy_from_slice(&seq.to_le_bytes());
        let encrypted_tail = aes256_gcm_encrypt_nonce(&self.channel_key, &iv, plain_payload)?;
        let mut enc = Vec::with_capacity(12 + encrypted_tail.len());
        enc.extend_from_slice(&iv);
        enc.extend_from_slice(&encrypted_tail);

        let mut pkt = vec![0u8; softbus_modem_framing::TDC_DATA_HEAD_SIZE + enc.len()];
        pkt[0..4].copy_from_slice(&softbus_modem_framing::MAGIC.to_le_bytes());
        pkt[4..8].copy_from_slice(&seq.to_le_bytes());
        pkt[8..12].copy_from_slice(&softbus_modem_framing::FLAG_BYTES.to_le_bytes());
        pkt[12..16].copy_from_slice(&(enc.len() as u32).to_le_bytes());
        pkt[softbus_modem_framing::TDC_DATA_HEAD_SIZE..].copy_from_slice(&enc);

        let mut guard = self.write.lock().await;
        let Some(writer) = guard.as_mut() else {
            return Err(ServiceEngineError::ObjectDisposed(
                "TDC channel write half is closed.".to_string(),
            ));
        };
        send_raw_ct(writer, &pkt, ct).await
    }

    async fn read_bytes_async(&self, ct: &CancellationToken) -> Option<Vec<u8>> {
        let mut guard = self.read.lock().await;
        let Some(reader) = guard.as_mut() else {
            self.is_open.store(false, Ordering::SeqCst);
            return None;
        };
        loop {
            let mut head = [0u8; softbus_modem_framing::TDC_DATA_HEAD_SIZE];
            match read_exact_ct(reader, &mut head, ct).await {
                Ok(()) => {}
                Err(err) => {
                    *self.last_read_close_reason.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(err.reason());
                    self.is_open.store(false, Ordering::SeqCst);
                    return None;
                }
            }
            let magic = u32::from_le_bytes(head[0..4].try_into().unwrap());
            let flags = u32::from_le_bytes(head[8..12].try_into().unwrap());
            let data_len = u32::from_le_bytes(head[12..16].try_into().unwrap());
            if magic != softbus_modem_framing::MAGIC
                || data_len > softbus_modem_framing::MAX_PACKET_SIZE as u32
            {
                *self.last_read_close_reason.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(format!(
                        "bad_head:magic=0x{:08X},flag={},len={}",
                        magic, flags, data_len
                    ));
                self.is_open.store(false, Ordering::SeqCst);
                return None;
            }
            let mut enc = vec![0u8; data_len as usize];
            if data_len > 0 {
                if let Err(err) = read_exact_ct(reader, &mut enc, ct).await {
                    *self.last_read_close_reason.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(err.reason());
                    self.is_open.store(false, Ordering::SeqCst);
                    return None;
                }
            }
            let min_cipher_len = SoftBusModemCrypto::IV_LENGTH + SoftBusModemCrypto::TAG_LENGTH;
            if data_len == 0
                || (data_len as usize) < min_cipher_len
                || (flags != softbus_modem_framing::FLAG_BYTES && flags != 2)
            {
                self.trace_tag(&format!(
                    "modem_tdc_ctrl_skip:{}:flag={},len={}",
                    self.channel_name, flags, data_len
                ));
                continue;
            }
            match SoftBusModemCrypto::decrypt_raw_aes_gcm(&self.channel_key, &enc) {
                Ok(plain) => return Some(plain),
                Err(err) => {
                    *self.last_read_close_reason.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some(format!("err:{}", map_modem_error(err).type_name()));
                    self.is_open.store(false, Ordering::SeqCst);
                    return None;
                }
            }
        }
    }

    async fn dispose_async(&self) {
        self.is_open.store(false, Ordering::SeqCst);
        let read = self.read.lock().await.take();
        drop(read);
        let write = self.write.lock().await.take();
        drop(write);
    }

    fn dispose(&self) {
        self.is_open.store(false, Ordering::SeqCst);
    }
}

impl Drop for TdcChannel {
    fn drop(&mut self) {
        self.is_open.store(false, Ordering::SeqCst);
    }
}

async fn send_raw_ct<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    ct: &CancellationToken,
) -> Result<(), ServiceEngineError> {
    tokio::select! {
        result = async {
            writer.write_all(data).await?;
            writer.flush().await?;
            Ok::<(), io::Error>(())
        } => result.map_err(ServiceEngineError::from),
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

async fn read_exact_timeout_ct<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
    timeout: Duration,
    ct: &CancellationToken,
) -> Result<(), ()> {
    let future = reader.read_exact(buffer);
    tokio::select! {
        result = tokio::time::timeout(timeout, future) => match result {
            Ok(Ok(_)) => Ok(()),
            _ => Err(()),
        },
        _ = ct.cancelled() => Err(()),
    }
}

// ---- Inbound SoftBus listeners (39778/40742/40743) ------------------------

struct InboundSoftBusServer {
    local_uuid: String,
    trace: Arc<dyn Fn(&str) + Send + Sync>,
    cancel: CancellationToken,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    auth_seq: Arc<AtomicI32>,
    lnn_key: Arc<Mutex<Option<Vec<u8>>>>,
    accept_logged: Arc<AtomicUsize>,
    rx_logged: Arc<AtomicUsize>,
    started: AtomicBool,
}

impl InboundSoftBusServer {
    fn new(local_uuid: &str, trace: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        Self {
            local_uuid: local_uuid.to_string(),
            trace,
            cancel: CancellationToken::new(),
            tasks: Mutex::new(Vec::new()),
            auth_seq: Arc::new(AtomicI32::new(0)),
            lnn_key: Arc::new(Mutex::new(None)),
            accept_logged: Arc::new(AtomicUsize::new(0)),
            rx_logged: Arc::new(AtomicUsize::new(0)),
            started: AtomicBool::new(false),
        }
    }

    fn trace_tag(&self, tag: &str) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.trace)(tag)));
    }

    fn start(&self) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        for port in [LOCAL_AUTH_PORT, LOCAL_SESSION_PORT, LOCAL_PROXY_PORT] {
            let listener = match std::net::TcpListener::bind(SocketAddr::from((
                Ipv4Addr::UNSPECIFIED,
                port as u16,
            ))) {
                Ok(listener) => listener,
                Err(err) => {
                    self.trace_tag(&format!("modem_inbound_skip:{}:{}", port, err.kind()));
                    continue;
                }
            };
            let _ = listener.set_nonblocking(true);
            let tokio_listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(err) => {
                    self.trace_tag(&format!("modem_inbound_skip:{}:{}", port, err.kind()));
                    continue;
                }
            };
            let local_uuid = self.local_uuid.clone();
            let trace = Arc::clone(&self.trace);
            let cancel = self.cancel.clone();
            let auth_seq = Arc::clone(&self.auth_seq);
            let lnn_key = Arc::clone(&self.lnn_key);
            let accept_logged = Arc::clone(&self.accept_logged);
            let rx_logged = Arc::clone(&self.rx_logged);
            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        accepted = tokio_listener.accept() => {
                            let Ok((client, _)) = accepted else { break };
                            if accept_logged.fetch_add(1, Ordering::SeqCst) < 30 {
                                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    trace(&format!("modem_inbound_accept:port={}", port));
                                }));
                            }
                            let local_uuid = local_uuid.clone();
                            let trace = Arc::clone(&trace);
                            let cancel = cancel.clone();
                            let auth_seq = Arc::clone(&auth_seq);
                            let lnn_key = Arc::clone(&lnn_key);
                            let rx_logged = Arc::clone(&rx_logged);
                            let _ = tokio::spawn(async move {
                                handle_inbound_client(
                                    client,
                                    port,
                                    local_uuid,
                                    trace,
                                    cancel,
                                    auth_seq,
                                    lnn_key,
                                    rx_logged,
                                )
                                .await;
                            });
                        }
                    }
                }
            });
            if let Ok(mut tasks) = self.tasks.lock() {
                tasks.push(handle);
            }
        }
    }

    fn attach_auth(&self, auth_seq: i32, lnn_key: &[u8]) {
        self.auth_seq.store(auth_seq, Ordering::SeqCst);
        *self.lnn_key.lock().unwrap_or_else(|e| e.into_inner()) = Some(lnn_key.to_vec());
    }
}

impl Drop for InboundSoftBusServer {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Ok(mut tasks) = self.tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_client(
    mut client: TcpStream,
    port: i32,
    local_uuid: String,
    trace: Arc<dyn Fn(&str) + Send + Sync>,
    cancel: CancellationToken,
    auth_seq: Arc<AtomicI32>,
    lnn_key: Arc<Mutex<Option<Vec<u8>>>>,
    rx_logged: Arc<AtomicUsize>,
) {
    loop {
        let mut head = vec![0u8; softbus_modem_framing::CONN_HEAD_SIZE];
        tokio::select! {
            _ = cancel.cancelled() => return,
            result = client.read_exact(&mut head) => {
                if let Err(err) = result {
                    if !cancel.is_cancelled() {
                        let _ = trace(&format!(
                            "modem_inbound_closed:port={}:{}",
                            port,
                            describe_stream_close(&err)
                        ));
                    }
                    return;
                }
            }
        }
        let Some(h) = softbus_modem_framing::try_unpack_conn_header(&head) else {
            if rx_logged.fetch_add(1, Ordering::SeqCst) < 50 {
                let _ = trace(&format!("modem_inbound_bad_head:port={}", port));
            }
            continue;
        };
        if rx_logged.fetch_add(1, Ordering::SeqCst) < 50 {
            let _ = trace(&format!(
                "modem_inbound_rx:port={},mod={},flag={},len={}",
                port, h.module, h.flag, h.len
            ));
        }
        let len = h.len as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            tokio::select! {
                _ = cancel.cancelled() => return,
                result = client.read_exact(&mut payload) => {
                    if let Err(err) = result {
                        if !cancel.is_cancelled() {
                            let _ = trace(&format!(
                                "modem_inbound_closed:port={}:{}",
                                port,
                                describe_stream_close(&err)
                            ));
                        }
                        return;
                    }
                }
            }
        }
        let key = lnn_key.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if port != LOCAL_SESSION_PORT
            || h.module != softbus_modem_framing::MODULE_SESSION
            || key.is_none()
            || payload.len() < 32
        {
            continue;
        }
        let Some(key) = key else { continue };
        if let Ok((plain, _)) = SoftBusModemCrypto::decrypt_with_key_index(&key, &payload) {
            let text = decode_null_trimmed_utf8(&plain);
            if try_get_json_int32(&text, "CODE") != Some(softbus_modem_framing::CODE_OPEN_CHANNEL) {
                continue;
            }
            let rsp_json = j_obj(vec![
                ("CODE", J::I(1)),
                ("API_VERSION", J::I(2)),
                ("DEVICE_ID", J::S(local_uuid.clone())),
                ("UID", J::I(0)),
                ("PID", J::I(1000)),
                ("TRANS_CAPABILITY", J::I(0)),
                ("MTU_SIZE", J::I(65536)),
                ("FIRST_DATA_SIZE", J::I(0)),
                ("PKG_NAME", J::S(String::new())),
                ("AUTH_STATE", J::S(String::new())),
                ("MY_HANDLE_ID", J::I(0)),
                ("PEER_HANDLE_ID", J::I(-1)),
            ]);
            if let Ok(enc_rsp) = SoftBusModemCrypto::encrypt_with_key_index(
                &key,
                auth_seq.load(Ordering::SeqCst),
                rsp_json.as_bytes(),
            ) {
                let reply_flag = ((h.flag as u32) | softbus_modem_framing::FLAG_REPLY) as i32;
                let pkt = softbus_modem_framing::pack_conn_frame(
                    softbus_modem_framing::MODULE_SESSION,
                    h.seq,
                    reply_flag,
                    &enc_rsp,
                );
                if client.write_all(&pkt).await.is_ok() {
                    let _ = client.flush().await;
                }
            }
        }
    }
}

// ---- Active bind / modem sessions -----------------------------------------

struct ActiveBindSession {
    tcp: TcpStream,
    peer_ip: String,
    peer_port: i32,
    local_udid: String,
    local_device_name: String,
    logical_session_id: i32,
    peer_network_id: String,
    peer_device_name: String,
}

impl ActiveBindSession {
    fn dispose(self) {
        drop(self.tcp);
    }
}

struct ActiveModemSession {
    transport_mode: String,
    local_p2p_ip: String,
    local_p2p_mac: String,
    p2p_interface_index: i32,
    p2p_interface_name: String,
    peer_p2p_ip: String,
    cell_info: Option<ModemCellularNetInfo>,
    go_host: Option<crate::SendWrapper<ModemWifiDirectGoHost>>,
    gc_client: Option<crate::SendWrapper<ModemWifiDirectGcClient>>,
    derived_key: Vec<u8>,
    auth_seq: i32,
    next_br_conn_seq: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
    inbound: Option<InboundSoftBusServer>,
    br_client: Option<Arc<BluetoothRfcommClient>>,
    lan_stream: Option<OwnedWriteHalf>,
    p2p_auth_stream: Option<OwnedWriteHalf>,
    ch_manual: Option<Arc<TdcChannel>>,
    ch_signal: Option<Arc<TdcChannel>>,
    ch_user: Option<Arc<TdcChannel>>,
    bg_group: BgGroup,
    remote_callback: RemoteCallbackSlot,
    low_latency_guard: Mutex<Option<WlanLowLatencyGuard>>,
}

impl ActiveModemSession {
    fn attach_low_latency_guard(&self, guard: Option<WlanLowLatencyGuard>) {
        let previous = {
            let mut slot = self
                .low_latency_guard
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *slot, guard)
        };
        drop(previous);
    }

    fn release_low_latency_guard(&self) {
        let previous = self
            .low_latency_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        drop(previous);
    }
}

impl Drop for ActiveModemSession {
    fn drop(&mut self) {
        if let Some(ch) = &self.ch_user {
            ch.dispose();
        }
        if let Some(ch) = &self.ch_signal {
            ch.dispose();
        }
        if let Some(ch) = &self.ch_manual {
            ch.dispose();
        }
        if let Some(br) = &self.br_client {
            br.dispose();
        }
    }
}

struct DModemHandshakeResult {
    ch_manual: Arc<TdcChannel>,
    ch_signal: Arc<TdcChannel>,
    ch_user: Arc<TdcChannel>,
    cell_info: Option<ModemCellularNetInfo>,
    remote_callback: RemoteCallbackSlot,
}

struct EngineState {
    state: String,
    transport_mode: String,
    local_p2p_ip: String,
    peer_p2p_ip: String,
    peer_device_name: String,
    dns_summary: String,
    mtu: i32,
    base_rx_bytes: i64,
    base_tx_bytes: i64,
    last_observed_rx_delta: i64,
    last_observed_tx_delta: i64,
    connected_at_utc: Option<SystemTime>,
    has_baseline_counters: bool,
    message: String,
}

impl EngineState {
    fn new() -> Self {
        Self {
            state: "idle".to_string(),
            transport_mode: String::new(),
            local_p2p_ip: String::new(),
            peer_p2p_ip: String::new(),
            peer_device_name: String::new(),
            dns_summary: String::new(),
            mtu: 0,
            base_rx_bytes: 0,
            base_tx_bytes: 0,
            last_observed_rx_delta: 0,
            last_observed_tx_delta: 0,
            connected_at_utc: None,
            has_baseline_counters: false,
            message: "未连接".to_string(),
        }
    }
}

type DisconnectedHandler = Arc<dyn Fn(ModemSessionSummary) + Send + Sync>;

/// Summary snapshot emitted once when an active communication-sharing session
/// disconnects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModemSessionSummary {
    pub peer_device_name: String,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub duration: Duration,
    pub reason: Option<String>,
}

impl Drop for EngineInner {
    fn drop(&mut self) {
        self.disposed.store(true, Ordering::SeqCst);
        let bind = self
            .bind_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(bind) = bind {
            bind.dispose();
        }
        let session = self
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.route_manager.rollback();
        drop(session);
    }
}

struct EngineInner {
    trust_store: ModemTrustStore,
    trace: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    route_manager: WindowsModemRouteManager,
    op_lock: tokio::sync::Mutex<()>,
    state: Mutex<EngineState>,
    bind_session: Mutex<Option<ActiveBindSession>>,
    active_session: Mutex<Option<ActiveModemSession>>,
    disconnected_handlers: Mutex<Vec<DisconnectedHandler>>,
    disposed: AtomicBool,
}

/// Manages one-time DeviceManager PIN binding, trust persistence, router-less
/// Classic BT RFCOMM triggering, Wi-Fi Direct GO hosting, the verified
/// `dmodem` control plane, and Mode B default-route lifecycle.
pub struct ModemShareEngine {
    inner: Arc<EngineInner>,
}

impl ModemShareEngine {
    pub fn new(
        trust_file_path: &str,
        trace: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> Result<Self, ServiceEngineError> {
        let trust_store = ModemTrustStore::new(trust_file_path).map_err(map_modem_error)?;
        Ok(Self {
            inner: Arc::new(EngineInner {
                trust_store,
                trace,
                route_manager: WindowsModemRouteManager::new(),
                op_lock: tokio::sync::Mutex::new(()),
                state: Mutex::new(EngineState::new()),
                bind_session: Mutex::new(None),
                active_session: Mutex::new(None),
                disconnected_handlers: Mutex::new(Vec::new()),
                disposed: AtomicBool::new(false),
            }),
        })
    }

    pub fn trust_file_path(&self) -> &Path {
        self.inner.trust_store.file_path()
    }

    pub fn on_session_disconnected<F>(&self, handler: F)
    where
        F: Fn(ModemSessionSummary) + Send + Sync + 'static,
    {
        self.inner
            .disconnected_handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::new(handler));
    }

    fn trace(&self, tag: &str) {
        if let Some(trace) = &self.inner.trace {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| trace(tag)));
        }
    }

    fn trace_ref(&self) -> Option<&dyn Fn(&str)> {
        self.inner.trace.as_ref().map(|f| &**f as &dyn Fn(&str))
    }

    fn set_state(
        &self,
        state: &str,
        transport_mode: &str,
        peer_p2p_ip: &str,
        dns_summary: &str,
        mtu: i32,
        message: &str,
    ) {
        let mut guard = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.state = state.to_string();
        guard.transport_mode = transport_mode.to_string();
        guard.peer_p2p_ip = peer_p2p_ip.to_string();
        guard.dns_summary = dns_summary.to_string();
        guard.mtu = mtu;
        guard.message = message.to_string();
        if state != "connected" {
            guard.has_baseline_counters = false;
        }
    }

    fn throw_if_disposed(&self) -> Result<(), ServiceEngineError> {
        if self.inner.disposed.load(Ordering::SeqCst) {
            Err(ServiceEngineError::ObjectDisposed(
                "Cannot access a disposed object: ModemShareEngine.".to_string(),
            ))
        } else {
            Ok(())
        }
    }

    fn dispose_bind_session(&self) {
        let session = self
            .inner
            .bind_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(session) = session {
            session.dispose();
        }
    }

    /// Returns a redacted, non-blocking status snapshot.
    pub fn get_snapshot(&self) -> ModemStatusSnapshot {
        let trust = self.inner.trust_store.load();
        let mut rx_delta = 0i64;
        let mut tx_delta = 0i64;

        let (
            state,
            transport_mode,
            local_p2p_ip,
            peer_p2p_ip,
            dns_summary,
            mtu,
            message,
            has_baseline,
            base_rx,
            base_tx,
        ) = {
            let guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                guard.state.clone(),
                guard.transport_mode.clone(),
                guard.local_p2p_ip.clone(),
                guard.peer_p2p_ip.clone(),
                guard.dns_summary.clone(),
                guard.mtu,
                guard.message.clone(),
                guard.has_baseline_counters,
                guard.base_rx_bytes,
                guard.base_tx_bytes,
            )
        };

        if state == "connected"
            && has_baseline
            && !local_p2p_ip.trim().is_empty()
            && {
                if let Some((cur_rx, cur_tx)) =
                    ModemWifiDirectGoHost::try_get_traffic_counters(&local_p2p_ip)
                {
                    rx_delta = (cur_rx - base_rx).max(0);
                    tx_delta = (cur_tx - base_tx).max(0);
                    true
                } else {
                    false
                }
            }
        {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.state == "connected" {
                guard.last_observed_rx_delta = guard.last_observed_rx_delta.max(rx_delta);
                guard.last_observed_tx_delta = guard.last_observed_tx_delta.max(tx_delta);
            }
        }

        ModemStatusSnapshot {
            state,
            bound: trust.is_some(),
            ready_for_bluetooth: trust
                .as_ref()
                .map(|t| t.is_complete_for_br_connect())
                .unwrap_or(false),
            peer_device_name: trust
                .as_ref()
                .map(|t| t.peer_device_name.clone())
                .unwrap_or_default(),
            transport_mode,
            peer_p2p_ip,
            dns_summary,
            mtu,
            rx_bytes: rx_delta,
            tx_bytes: tx_delta,
            message,
        }
    }

    // ---- Two-phase PIN bind ----------------------------------------------

    pub async fn start_pin_bind_async(
        &self,
        peer_ip: Option<&str>,
        peer_port: i32,
        local_device_name: &str,
        ct: &CancellationToken,
    ) -> Result<ModemStatusSnapshot, ServiceEngineError> {
        let _guard = tokio::select! {
            guard = self.inner.op_lock.lock() => guard,
            _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
        };

        let result: Result<(), ServiceEngineError> = async {
            self.throw_if_disposed()?;
            self.disconnect_internal_async(None).await;
            self.dispose_bind_session();

            self.set_state(
                "binding",
                "",
                "",
                "",
                0,
                "正在查找或连接手机…",
            );
            let mut resolved_ip = peer_ip.unwrap_or("").trim().to_string();
            let resolved_port = if peer_port > 0 {
                peer_port
            } else {
                DEFAULT_AUTH_PORT
            };

            if resolved_ip.trim().is_empty() {
                let discovered = self
                    .try_discover_peer_lan_ip_async(
                        local_device_name,
                        Duration::from_secs(3),
                        ct,
                    )
                    .await?;
                let Some(discovered) = discovered.filter(|ip| !ip.trim().is_empty()) else {
                    self.set_state(
                        "error",
                        "",
                        "",
                        "",
                        0,
                        "未发现手机，请填写手机局域网 IP 后重试。",
                    );
                    return Ok(());
                };
                resolved_ip = discovered;
            }

            let Ok(parsed_ip) = resolved_ip.parse::<Ipv4Addr>() else {
                self.set_state(
                    "error",
                    "",
                    "",
                    "",
                    0,
                    "手机 IPv4 地址格式无效。",
                );
                return Ok(());
            };

            let safe_device_name = if local_device_name.trim().is_empty() {
                machine_name()
            } else {
                local_device_name.trim().to_string()
            };
            let local_udid = ModemTrustStore::generate_local_udid();
            let device_id_hash = DmHash::get_udid_hash(&local_udid);
            let account_id_hash = DmHash::get_account_id_hash16(DEFAULT_ACCOUNT_ID);
            let token_id_hash = DmHash::get_token_id_hash(&DEFAULT_TOKEN_ID.to_string());
            let logical_session_id = random_i32_range(100_000_000, 999_999_999);
            let req_id: i64 = rand::thread_rng().gen_range(1_000_000_000i64..9_999_999_999i64);
            let req_id = req_id.to_string();

            let mut tcp = tokio::select! {
                result = tokio::time::timeout(
                    Duration::from_secs(5),
                    TcpStream::connect(SocketAddr::new(IpAddr::V4(parsed_ip), resolved_port as u16)),
                ) => match result {
                    Ok(res) => res.map_err(ServiceEngineError::from)?,
                    Err(_) => return Err(ServiceEngineError::Cancelled),
                },
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            };
            self.trace("modem_bind_tcp_ok");

            let open_json = j_obj(vec![
                ("CODE", J::I(4)),
                ("DEVICE_ID", J::S(local_udid.clone())),
                ("PEER_NETWORK_ID", J::S(String::new())),
                (
                    "PKG_NAME",
                    J::S("ohos.distributedhardware.devicemanager".to_string()),
                ),
                (
                    "SRC_BUS_NAME",
                    J::S("ohos.distributedhardware.devicemanager.resident".to_string()),
                ),
                (
                    "DST_BUS_NAME",
                    J::S("ohos.distributedhardware.devicemanager.resident".to_string()),
                ),
                ("REQ_ID", J::S(req_id)),
                ("MTU_SIZE", J::I(4096)),
                ("API_VERSION", J::I(2)),
                ("ROUTE_TYPE", J::I(2)),
            ]);
            let mut open_bytes = open_json.into_bytes();
            open_bytes.push(0);
            send_conn_frame_writer(
                &mut tcp,
                softbus_modem_framing::MODULE_AUTH_CHANNEL,
                1,
                0,
                &open_bytes,
                ct,
            )
            .await?;

            let open_reply =
                read_conn_frame_timed(&mut tcp, Some(Duration::from_secs(5)), ct).await;
            if open_reply.is_none() {
                return Err(ServiceEngineError::Io("bind_open_timeout".to_string()));
            }

            let nego_json = j_obj(vec![
                ("MSG_TYPE", J::I(80)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("dmVersion", J::S(String::new())),
                ("edition", J::S("5.0.5".to_string())),
                ("dmVersionV2", J::S(DM_VERSION.to_string())),
                ("pkgName", J::S(DEFAULT_PKG_NAME.to_string())),
                ("PEER_PKG_NAME", J::S(DEFAULT_PKG_NAME.to_string())),
                ("bundleNameV2", J::S(DEFAULT_PKG_NAME.to_string())),
                ("PEER_BUNDLE_NAME_V2", J::S(DEFAULT_PKG_NAME.to_string())),
                ("userId", J::I(DEFAULT_USER_ID as i64)),
                ("deviceName", J::S(safe_device_name.clone())),
                ("deviceIdHash", J::S(device_id_hash)),
                ("accountIdHash", J::S(account_id_hash)),
                ("tokenIdHash", J::S(token_id_hash)),
                ("extraInfo", J::S("{}".to_string())),
                ("ultrasonicSide", J::I(0)),
                ("peerDisplayId", J::I(0)),
                ("hostPkgLabel", J::S("Fenxiang".to_string())),
                ("business_id", J::S(String::new())),
            ]);
            send_conn_frame_writer(
                &mut tcp,
                softbus_modem_framing::MODULE_AUTH_MSG,
                2,
                0,
                nego_json.as_bytes(),
                ct,
            )
            .await?;

            let nego_reply = read_next_dm_msg(&mut tcp, Duration::from_secs(5), ct).await;
            let Some(nego_reply) = nego_reply else {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_acl_negotiate_failed".to_string(),
                ));
            };
            if try_get_msg_type(&nego_reply.payload) != Some(90) {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_acl_negotiate_failed".to_string(),
                ));
            }
            let nego_text = decode_null_trimmed_utf8(&nego_reply.payload);
            let peer_network_id = try_get_json_string(&nego_text, "networkId").unwrap_or_default();
            let peer_device_name =
                try_get_json_string(&nego_text, "deviceName").unwrap_or_default();

            let confirm_json = j_obj(vec![
                ("MSG_TYPE", J::I(100)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("AUTHTYPE", J::I(1)),
                ("aclTypeList", J::S("null".to_string())),
                ("certTypeList", J::S("null".to_string())),
                ("DEVICETYPE", J::I(17)),
                ("deviceName", J::S(safe_device_name.clone())),
                ("extraInfo", J::S("{}".to_string())),
                ("CUSTOMDESC", J::S("Fenxiang 通信共享".to_string())),
            ]);
            send_conn_frame_writer(
                &mut tcp,
                softbus_modem_framing::MODULE_AUTH_MSG,
                3,
                0,
                confirm_json.as_bytes(),
                ct,
            )
            .await?;

            self.set_state(
                "binding",
                "",
                "",
                "",
                0,
                "请在手机上点击「始终信任」，等待显示 6 位连接码…",
            );
            let confirm_reply = read_next_dm_msg(&mut tcp, Duration::from_secs(90), ct).await;
            let Some(confirm_reply) = confirm_reply else {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_user_confirm_rejected".to_string(),
                ));
            };
            if try_get_msg_type(&confirm_reply.payload) != Some(110) {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_user_confirm_rejected".to_string(),
                ));
            }

            *self
                .inner
                .bind_session
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(ActiveBindSession {
                tcp,
                peer_ip: parsed_ip.to_string(),
                peer_port: resolved_port,
                local_udid,
                local_device_name: safe_device_name,
                logical_session_id,
                peer_network_id,
                peer_device_name,
            });
            self.set_state(
                "awaiting_pin",
                "",
                "",
                "",
                0,
                "手机已确认，请输入屏幕上显示的 6 位连接码。",
            );
            self.trace("modem_bind_ready_for_pin");
            Ok(())
        }
        .await;

        match result {
            Ok(()) => Ok(self.get_snapshot()),
            Err(err) if err.is_cancelled() => {
                self.set_state("idle", "", "", "", 0, "已取消绑定。");
                Ok(self.get_snapshot())
            }
            Err(err) => {
                self.trace(&format!("modem_bind_start_failed:{}", err.type_name()));
                self.set_state(
                    "error",
                    "",
                    "",
                    "",
                    0,
                    "发起绑定失败，请确认手机已开启通信共享且处于同一局域网。",
                );
                Ok(self.get_snapshot())
            }
        }
    }

    pub async fn submit_pin_async(
        &self,
        pin_code: &str,
        ct: &CancellationToken,
    ) -> Result<ModemStatusSnapshot, ServiceEngineError> {
        let cleaned_pin = pin_code.trim();
        if cleaned_pin.chars().count() < 6 || !cleaned_pin.chars().all(|c| c.is_ascii_digit()) {
            self.set_state(
                "awaiting_pin",
                "",
                "",
                "",
                0,
                "请输入有效的 6 位数字连接码。",
            );
            return Ok(self.get_snapshot());
        }

        let _guard = tokio::select! {
            guard = self.inner.op_lock.lock() => guard,
            _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
        };
        let mut session = self
            .inner
            .bind_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        let result: Result<(), ServiceEngineError> = async {
            self.throw_if_disposed()?;
            let Some(session_ref) = session.as_mut() else {
                self.set_state(
                    "error",
                    "",
                    "",
                    "",
                    0,
                    "当前没有等待连接码的绑定会话。",
                );
                return Ok(());
            };

            self.set_state(
                "binding",
                "",
                "",
                "",
                0,
                "正在校验连接码并保存信任关系…",
            );
            let logical_session_id = session_ref.logical_session_id;

            let mut hi_chain = HiChainPinClient::new();
            let start_hi_chain = hi_chain.build_start_packet(logical_session_id);
            let msg120 = j_obj(vec![
                ("MSG_TYPE", J::I(120)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("data", J::S(start_hi_chain)),
            ]);
            send_dm_msg(&mut session_ref.tcp, 4, msg120, ct).await?;

            let reply130 =
                read_next_dm_msg(&mut session_ref.tcp, Duration::from_secs(15), ct).await;
            let Some(reply130) = reply130 else {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_pin_130_failed".to_string(),
                ));
            };
            if try_get_msg_type(&reply130.payload) != Some(130) {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_pin_130_failed".to_string(),
                ));
            }
            let data130 = try_get_json_string(
                &decode_null_trimmed_utf8(&reply130.payload),
                "data",
            )
            .ok_or_else(|| {
                ServiceEngineError::InvalidData("missing_130_data".to_string())
            })?;
            let finish_hi_chain = hi_chain
                .process_server_start_and_build_finish(&data130, cleaned_pin, None)
                .map_err(map_modem_error)?;
            let msg121 = j_obj(vec![
                ("MSG_TYPE", J::I(121)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("data", J::S(finish_hi_chain)),
            ]);
            send_dm_msg(&mut session_ref.tcp, 5, msg121, ct).await?;

            let reply131 =
                read_next_dm_msg(&mut session_ref.tcp, Duration::from_secs(15), ct).await;
            let Some(reply131) = reply131 else {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_pin_131_failed".to_string(),
                ));
            };
            if try_get_msg_type(&reply131.payload) != Some(131) {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_pin_131_failed".to_string(),
                ));
            }
            let data131 = try_get_json_string(
                &decode_null_trimmed_utf8(&reply131.payload),
                "data",
            )
            .ok_or_else(|| {
                ServiceEngineError::InvalidData("missing_131_data".to_string())
            })?;
            let pin_session_key = hi_chain
                .verify_server_finish(&data131, true)
                .map_err(map_modem_error)?;

            let (lnn_priv, lnn_pub) = fenxiang_core::modem::modem_crypto::generate_ed25519_agreement_key_pair()
                .map_err(map_modem_error)?;
            let (tx_priv, tx_pub) = fenxiang_core::modem::modem_crypto::generate_ed25519_agreement_key_pair()
                .map_err(map_modem_error)?;
            let plain140 = j_obj(vec![
                ("lnnPublicKey", J::S(HiChainPinClient::to_lower_hex(&lnn_pub))),
                (
                    "transmitPublicKey",
                    J::S(HiChainPinClient::to_lower_hex(&tx_pub)),
                ),
                ("DEVICEID", J::S(session_ref.local_udid.clone())),
                ("peerUserSpaceId", J::I(DEFAULT_USER_ID as i64)),
                ("tokenId", J::I(DEFAULT_TOKEN_ID)),
            ]);
            let enc140 = DmCryptoMgr::encrypt_message(&pin_session_key, &plain140)
                .map_err(map_modem_error)?;
            let msg140 = j_obj(vec![
                ("MSG_TYPE", J::I(140)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("data", J::S(enc140)),
            ]);
            send_dm_msg(&mut session_ref.tcp, 6, msg140, ct).await?;

            let reply150 =
                read_next_dm_msg(&mut session_ref.tcp, Duration::from_secs(15), ct).await;
            let Some(reply150) = reply150 else {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_cred_150_failed".to_string(),
                ));
            };
            if try_get_msg_type(&reply150.payload) != Some(150) {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_cred_150_failed".to_string(),
                ));
            }

            let mut peer_udid = String::new();
            let mut lnn_psk: Option<Vec<u8>> = None;
            let mut tx_psk: Option<Vec<u8>> = None;
            if let Some(enc150) = try_get_json_string(
                &decode_null_trimmed_utf8(&reply150.payload),
                "data",
            )
            .filter(|s| !s.is_empty())
            {
                let plain150 =
                    DmCryptoMgr::decrypt_message(&pin_session_key, &enc150)
                        .map_err(map_modem_error)?;
                peer_udid = try_get_json_string(&plain150, "DEVICEID").unwrap_or_default();
                if let Some(peer_lnn_pub_hex) =
                    try_get_json_string(&plain150, "lnnPublicKey")
                {
                    if !peer_lnn_pub_hex.trim().is_empty() {
                        let peer_pub = decode_hex(&peer_lnn_pub_hex)?;
                        lnn_psk = Some(
                            fenxiang_core::modem::modem_crypto::ed25519_agree_shared_secret(
                                &lnn_priv, &peer_pub,
                            )
                            .map_err(map_modem_error)?,
                        );
                    }
                }
                if let Some(peer_tx_pub_hex) =
                    try_get_json_string(&plain150, "transmitPublicKey")
                {
                    if !peer_tx_pub_hex.trim().is_empty() {
                        let peer_pub = decode_hex(&peer_tx_pub_hex)?;
                        tx_psk = Some(
                            fenxiang_core::modem::modem_crypto::ed25519_agree_shared_secret(
                                &tx_priv, &peer_pub,
                            )
                            .map_err(map_modem_error)?,
                        );
                    }
                }
            }

            const LOCAL_LNN_CRED_ID: &str = "fenxiang_lnn_cred_001";
            const LOCAL_TX_CRED_ID: &str = "fenxiang_tx_cred_001";
            let plain141 = j_obj(vec![
                ("transmitCredentialId", J::S(LOCAL_TX_CRED_ID.to_string())),
                ("lnnCredentialId", J::S(LOCAL_LNN_CRED_ID.to_string())),
            ]);
            let enc141 = DmCryptoMgr::encrypt_message(&pin_session_key, &plain141)
                .map_err(map_modem_error)?;
            let msg141 = j_obj(vec![
                ("MSG_TYPE", J::I(141)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("data", J::S(enc141)),
            ]);
            send_dm_msg(&mut session_ref.tcp, 7, msg141, ct).await?;

            let reply151 =
                read_next_dm_msg(&mut session_ref.tcp, Duration::from_secs(15), ct).await;
            let Some(reply151) = reply151 else {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_sk_151_failed".to_string(),
                ));
            };
            if try_get_msg_type(&reply151.payload) != Some(151) {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_sk_151_failed".to_string(),
                ));
            }

            let mut peer_lnn_cred_id = String::new();
            let mut peer_tx_cred_id = String::new();
            if let Some(enc151) = try_get_json_string(
                &decode_null_trimmed_utf8(&reply151.payload),
                "data",
            )
            .filter(|s| !s.is_empty())
            {
                let plain151 =
                    DmCryptoMgr::decrypt_message(&pin_session_key, &enc151)
                        .map_err(map_modem_error)?;
                peer_lnn_cred_id =
                    try_get_json_string(&plain151, "lnnCredentialId").unwrap_or_default();
                peer_tx_cred_id =
                    try_get_json_string(&plain151, "transmitCredentialId").unwrap_or_default();
            }

            let now_ms_value = now_ms();
            let dm_access_json = j_obj(vec![
                ("deviceName", J::S(session_ref.local_device_name.clone())),
                ("deviceNameFull", J::S(session_ref.local_device_name.clone())),
                ("deviceId", J::S(session_ref.local_udid.clone())),
                ("userId", J::I(DEFAULT_USER_ID as i64)),
                ("accountId", J::S(DEFAULT_ACCOUNT_ID.to_string())),
                ("tokenId", J::I(DEFAULT_TOKEN_ID)),
                ("bundleName", J::S(DEFAULT_PKG_NAME.to_string())),
                ("pkgName", J::S(DEFAULT_PKG_NAME.to_string())),
                ("bindLevel", J::I(2)),
                ("sessionKeyId", J::I(1)),
                ("skTimeStamp", J::I(now_ms_value)),
            ]);
            let sync_msg_str = j_obj(vec![
                ("accessAppSKId", J::S("1".to_string())),
                ("accessAppSKTimeStamp", J::I(now_ms_value)),
                ("transmitCredentialId", J::S(LOCAL_TX_CRED_ID.to_string())),
                (
                    "accessUserSKId",
                    J::S(LOCAL_ACCESS_USER_SK_ID.to_string()),
                ),
                ("accessUserSKTimeStamp", J::I(now_ms_value)),
                ("lnnCredentialId", J::S(LOCAL_LNN_CRED_ID.to_string())),
                ("dmVersion", J::S(DM_VERSION.to_string())),
                ("dmAccess", J::Raw(dm_access_json)),
                ("proxy", J::S(String::new())),
                (
                    "aclCheckSum",
                    J::S("[{\"aclHashList\":\"[]\",\"aclVersion\":\"5.1.0\"}]".to_string()),
                ),
                ("isCommonFlag", J::B(true)),
                ("dmCertChain", J::S("common".to_string())),
            ]);
            let sync_bytes = sync_msg_str.into_bytes();
            let plain180 = j_obj(vec![
                ("compressOriLen", J::I(sync_bytes.len() as i64)),
                (
                    "compressMsg",
                    J::S(base64_encode(&DmCryptoMgr::zlib_compress(&sync_bytes))),
                ),
            ]);
            let enc180 = DmCryptoMgr::encrypt_message(&pin_session_key, &plain180)
                .map_err(map_modem_error)?;
            let msg180 = j_obj(vec![
                ("MSG_TYPE", J::I(180)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("syncMessage", J::S(enc180)),
            ]);
            send_dm_msg(&mut session_ref.tcp, 8, msg180, ct).await?;

            let reply190 =
                read_next_dm_msg(&mut session_ref.tcp, Duration::from_secs(15), ct).await;
            let Some(reply190) = reply190 else {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_sync_190_failed".to_string(),
                ));
            };
            if try_get_msg_type(&reply190.payload) != Some(190) {
                return Err(ServiceEngineError::InvalidOperation(
                    "bind_sync_190_failed".to_string(),
                ));
            }

            let mut peer_access_user_sk_id = 0i32;
            let mut peer_access_app_sk_id = 0i32;
            if let Some(enc190) = try_get_json_string(
                &decode_null_trimmed_utf8(&reply190.payload),
                "syncMessage",
            )
            .filter(|s| !s.is_empty())
            {
                let plain190_wrap =
                    DmCryptoMgr::decrypt_message(&pin_session_key, &enc190)
                        .map_err(map_modem_error)?;
                let compress_b64 = try_get_json_string(&plain190_wrap, "compressMsg");
                let plain190 = match compress_b64.filter(|s| !s.is_empty()) {
                    Some(b64) => {
                        let compressed = base64_decode(&b64)?;
                        let plain_bytes = DmCryptoMgr::zlib_decompress(&compressed)
                            .map_err(map_modem_error)?;
                        String::from_utf8_lossy(&plain_bytes).into_owned()
                    }
                    None => plain190_wrap,
                };
                peer_access_user_sk_id =
                    try_get_json_int32(&plain190, "accessUserSKId").unwrap_or(0);
                peer_access_app_sk_id =
                    try_get_json_int32(&plain190, "accessAppSKId").unwrap_or(0);
                if let Some(value) = try_get_json_string(&plain190, "lnnCredentialId") {
                    peer_lnn_cred_id = value;
                }
                if let Some(value) = try_get_json_string(&plain190, "transmitCredentialId") {
                    peer_tx_cred_id = value;
                }
            }

            let msg200 = j_obj(vec![
                ("MSG_TYPE", J::I(200)),
                ("logicalSessionId", J::I(logical_session_id as i64)),
                ("REPLY", J::I(0)),
                ("reason", J::I(0)),
                ("remainingFrozenTime", J::I(0)),
            ]);
            send_dm_msg(&mut session_ref.tcp, 9, msg200, ct).await?;
            let _ = read_next_dm_msg(&mut session_ref.tcp, Duration::from_secs(10), ct).await;

            let mut trust = ModemTrustState {
                local_udid: session_ref.local_udid.clone(),
                local_device_name: session_ref.local_device_name.clone(),
                local_account_id: DEFAULT_ACCOUNT_ID.to_string(),
                local_token_id: DEFAULT_TOKEN_ID,
                local_user_id: DEFAULT_USER_ID,
                local_lnn_cred_id: LOCAL_LNN_CRED_ID.to_string(),
                local_tx_cred_id: LOCAL_TX_CRED_ID.to_string(),
                peer_device_name: session_ref.peer_device_name.clone(),
                peer_udid,
                peer_network_id: session_ref.peer_network_id.clone(),
                peer_last_lan_ip: session_ref.peer_ip.clone(),
                peer_last_lan_port: session_ref.peer_port,
                peer_lnn_cred_id,
                peer_tx_cred_id,
                peer_access_user_sk_id,
                peer_access_app_sk_id,
                pin_session_key_hex: HiChainPinClient::to_lower_hex(&pin_session_key),
                lnn_psk_hex: lnn_psk
                    .as_ref()
                    .map(|b| HiChainPinClient::to_lower_hex(b))
                    .unwrap_or_default(),
                tx_psk_hex: tx_psk
                    .as_ref()
                    .map(|b| HiChainPinClient::to_lower_hex(b))
                    .unwrap_or_default(),
                ..Default::default()
            };

            if let Some(session) = session.take() {
                session.dispose();
            }

            self.populate_peer_metadata_over_lan_async(&mut trust, ct).await;
            self.inner
                .trust_store
                .save(&mut trust)
                .map_err(map_modem_error)?;
            self.trace(if trust.is_complete_for_br_connect() {
                "modem_bind_ok:br_ready"
            } else {
                "modem_bind_ok:lan_only"
            });
            self.set_state(
                "idle",
                "",
                "",
                "",
                0,
                if trust.is_complete_for_br_connect() {
                    "绑定成功，已支持脱离路由器通过纯蓝牙触发通信共享。"
                } else {
                    "绑定成功。"
                },
            );
            Ok(())
        }
        .await;

        if let Some(session) = session.take() {
            session.dispose();
        }

        match result {
            Ok(()) => Ok(self.get_snapshot()),
            Err(err) => {
                self.trace(&format!("modem_bind_pin_failed:{}", err.type_name()));
                self.set_state(
                    "error",
                    "",
                    "",
                    "",
                    0,
                    "连接码校验失败或绑定超时，请重新发起绑定。",
                );
                Ok(self.get_snapshot())
            }
        }
    }

    pub async fn cancel_pin_bind_async(&self) -> ModemStatusSnapshot {
        let _guard = self.inner.op_lock.lock().await;
        self.dispose_bind_session();
        if self
            .inner
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_none()
        {
            self.set_state("idle", "", "", "", 0, "已取消绑定。");
        }
        self.get_snapshot()
    }

    pub async fn unbind_async(&self) -> Result<ModemStatusSnapshot, ServiceEngineError> {
        let _guard = self.inner.op_lock.lock().await;
        self.dispose_bind_session();
        self.disconnect_internal_async(None).await;
        self.inner
            .trust_store
            .delete()
            .map_err(map_modem_error)?;
        self.trace("modem_unbound");
        self.set_state("idle", "", "", "", 0, "已解除通信共享绑定。");
        Ok(self.get_snapshot())
    }

    // ---- Connect / Disconnect --------------------------------------------

    pub async fn connect_async(
        &self,
        local_device_name: &str,
        apply_system_route: bool,
        ct: &CancellationToken,
    ) -> Result<ModemStatusSnapshot, ServiceEngineError> {
        let _guard = tokio::select! {
            guard = self.inner.op_lock.lock() => guard,
            _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
        };
        self.throw_if_disposed()?;
        if self
            .inner
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return Ok(self.get_snapshot());
        }
        self.dispose_bind_session();

        let Some(trust) = self.inner.trust_store.load() else {
            self.set_state(
                "error",
                "",
                "",
                "",
                0,
                "尚未绑定手机，请先完成一次性连接码绑定。",
            );
            return Ok(self.get_snapshot());
        };
        if !trust.is_complete_for_br_connect() && !trust.is_complete_for_lan_connect() {
            self.set_state(
                "error",
                "",
                "",
                "",
                0,
                "尚未绑定手机，请先完成一次性连接码绑定。",
            );
            return Ok(self.get_snapshot());
        }

        let effective_name = if !trust.local_device_name.trim().is_empty() {
            trust.local_device_name.clone()
        } else if !local_device_name.trim().is_empty() {
            local_device_name.trim().to_string()
        } else {
            machine_name()
        };
        let pin_session_key = decode_hex(&trust.pin_session_key_hex)?;
        let derived_key = DmHash::derive_normalized_lnn_key(
            &pin_session_key,
            &trust.local_lnn_cred_id,
            &trust.peer_lnn_cred_id,
        )
        .map_err(map_modem_error)?;
        let local_uuid = compute_sha256_lower_hex(&format!("fenxiang-uuid-{}", trust.local_udid));
        let local_network_id =
            compute_sha256_lower_hex(&format!("fenxiang-netid-{}", trust.local_udid));

        let session_result: Result<Option<ActiveModemSession>, ServiceEngineError> = async {
            let session: Option<ActiveModemSession>;
            if trust.is_complete_for_br_connect() {
                self.trace("modem_connect_mode:br_gc_primary");
                self.set_state(
                    "connecting",
                    "BR+P2P-GC",
                    "",
                    "",
                    0,
                    "正在通过纯蓝牙请求手机建立直连热点…",
                );
                session = self
                    .try_connect_as_gc_via_br_async(
                        &trust,
                        &effective_name,
                        &derived_key,
                        &local_uuid,
                        &local_network_id,
                        ct,
                    )
                    .await?;
            } else if trust.is_complete_for_lan_connect()
                && ModemWifiDirectGoHost::is_any_sta_connected()
            {
                self.set_state(
                    "connecting",
                    "",
                    "",
                    "",
                    0,
                    "正在启动 Wi-Fi Direct 通道…",
                );
                let mut go_host = Some(ModemWifiDirectGoHost::new());
                let mut go_info: Option<ModemGoInfo> = None;
                {
                    let host = go_host.as_ref().expect("go host");
                    let (rcancel, watcher) = bridge_cancel(ct);
                    let result = host
                        .start_async_with_cancel(Duration::from_secs(18), Some(&rcancel))
                        .await;
                    watcher.abort();
                    match result {
                        Ok(info) => {
                            self.trace(&format!(
                                "modem_go_started:freq={},if={}",
                                info.frequency_mhz, info.interface_index
                            ));
                            go_info = Some(info);
                        }
                        Err(GoError::Radio(rex)) => {
                            go_host = None;
                            self.trace(&format!(
                                "modem_go_failed:{}",
                                rex.reason().as_str()
                            ));
                        }
                        Err(err) => {
                            go_host = None;
                            self.trace(&format!(
                                "modem_go_failed:{}",
                                map_go_error(err).type_name()
                            ));
                        }
                    }
                }

                if let (Some(host), Some(info)) = (go_host, go_info) {
                    self.set_state(
                        "connecting",
                        "LAN+P2P",
                        "",
                        "",
                        0,
                        "正在尝试局域网回退连接…",
                    );
                    let candidate = self
                        .try_connect_via_transport_async(
                            false,
                            host,
                            info,
                            &trust,
                            &effective_name,
                            &derived_key,
                            &local_uuid,
                            &local_network_id,
                            ct,
                        )
                        .await?;
                    session = candidate;
                } else {
                    self.set_state(
                        "error",
                        "",
                        "",
                        "",
                        0,
                        "启动 Wi-Fi Direct 失败，请检查无线网卡状态。",
                    );
                    return Ok(None);
                }
            } else {
                self.set_state(
                    "error",
                    "",
                    "",
                    "",
                    0,
                    "当前未保存蓝牙绑定信息且未连接局域网，请先在同一局域网重新绑定一次。",
                );
                return Ok(None);
            }
            Ok(session)
        }
        .await;

        let mut session = match session_result {
            Ok(session) => session,
            Err(err) if err.is_cancelled() => {
                self.set_state("idle", "", "", "", 0, "已取消连接。");
                return Ok(self.get_snapshot());
            }
            Err(err) => {
                self.trace(&format!(
                    "modem_connect_failed:{}",
                    describe_error_for_trace(&err)
                ));
                self.set_state(
                    "error",
                    "",
                    "",
                    "",
                    0,
                    "连接通信共享失败，请确认手机已开启「通信共享」、关闭「个人热点」并保持蓝牙/Wi-Fi 开启。",
                );
                return Ok(self.get_snapshot());
            }
        };

        let Some(session_ref) = session.as_mut() else {
            self.set_state(
                "error",
                "",
                "",
                "",
                0,
                "连接通信共享失败，请确认手机已开启「通信共享」、关闭「个人热点」并保持蓝牙/Wi-Fi 开启。",
            );
            return Ok(self.get_snapshot());
        };

        let dns_list = session_ref
            .cell_info
            .as_ref()
            .map(|c| c.ipv4_dns_servers.clone())
            .unwrap_or_default();
        let mtu = session_ref
            .cell_info
            .as_ref()
            .map(|c| c.mtu)
            .unwrap_or(DEFAULT_MTU);
        let dns_summary = if dns_list.is_empty() {
            "223.5.5.5, 119.29.29.29".to_string()
        } else {
            dns_list.join(", ")
        };

        if apply_system_route {
            let apply_result = self.inner.route_manager.apply(
                session_ref.p2p_interface_index,
                &session_ref.p2p_interface_name,
                &session_ref.peer_p2p_ip,
                Some(&dns_list),
                mtu,
                session_ref.gc_client.is_some(),
            );
            if let Err(err) = apply_result {
                self.trace(&format!(
                    "modem_route_failed:{}",
                    match err {
                        fenxiang_radio::modem::route_manager::RouteError::Argument { .. }
                        | fenxiang_radio::modem::route_manager::RouteError::ArgumentOutOfRange { .. } => {
                            "ArgumentException"
                        }
                        _ => "InvalidOperationException",
                    }
                ));
                if let Some(session) = session.take() {
                    self.tear_down_session_async(session, true).await;
                }
                self.set_state("error", "", "", "", 0, "配置系统默认路由失败。");
                return Ok(self.get_snapshot());
            }
            self.trace(&format!(
                "modem_route_applied:mode={},mtu={},dnsCount={}",
                session_ref.transport_mode,
                mtu,
                dns_list.len()
            ));
        }

        session_ref.attach_low_latency_guard(WlanLowLatencyGuard::try_acquire(
            self.trace_ref(),
        ));

        let (base_rx, base_tx, has_counters) =
            match ModemWifiDirectGoHost::try_get_traffic_counters(&session_ref.local_p2p_ip) {
                Some((rx, tx)) => (rx, tx, true),
                None => (0, 0, false),
            };

        let remote_callback = session_ref.remote_callback.clone();
        let weak = Arc::downgrade(&self.inner);
        remote_callback.set(Some(Arc::new(move || {
            if let Some(inner) = weak.upgrade() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let engine = ModemShareEngine { inner };
                        let _ = engine
                            .disconnect_async(Some("P2P 链路已中断，已自动恢复网络"))
                            .await;
                    });
                }
            }
        })));

        let session_ref = session.take().expect("session present");
        let transport_mode = session_ref.transport_mode.clone();
        let local_p2p_ip = session_ref.local_p2p_ip.clone();
        let peer_p2p_ip = session_ref.peer_p2p_ip.clone();
        *self
            .inner
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(session_ref);
        {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.state = "connected".to_string();
            guard.transport_mode = transport_mode.clone();
            guard.local_p2p_ip = local_p2p_ip;
            guard.peer_p2p_ip = peer_p2p_ip;
            guard.peer_device_name = trust.peer_device_name.clone();
            guard.dns_summary = dns_summary;
            guard.mtu = mtu;
            guard.base_rx_bytes = base_rx;
            guard.base_tx_bytes = base_tx;
            guard.last_observed_rx_delta = 0;
            guard.last_observed_tx_delta = 0;
            guard.connected_at_utc = Some(now_utc());
            guard.has_baseline_counters = has_counters;
            guard.message = "已连接".to_string();
        }
        self.trace(&format!(
            "modem_connected:mode={},mtu={}",
            transport_mode, mtu
        ));
        Ok(self.get_snapshot())
    }

    pub async fn disconnect_async(
        &self,
        reason: Option<&str>,
    ) -> Result<ModemStatusSnapshot, ServiceEngineError> {
        let _guard = self.inner.op_lock.lock().await;
        self.disconnect_internal_async(reason).await;
        Ok(self.get_snapshot())
    }

    async fn disconnect_internal_async(&self, reason: Option<&str>) {
        let session = self
            .inner
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        let Some(session) = session else {
            self.inner.route_manager.rollback();
            {
                let mut guard = self
                    .inner
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if matches!(guard.state.as_str(), "connected" | "connecting" | "disconnecting") {
                    guard.state = "idle".to_string();
                    guard.transport_mode.clear();
                    guard.local_p2p_ip.clear();
                    guard.peer_p2p_ip.clear();
                    guard.dns_summary.clear();
                    guard.mtu = 0;
                    guard.has_baseline_counters = false;
                    guard.message = if reason.map(|r| r.trim().is_empty()).unwrap_or(true) {
                        "未连接".to_string()
                    } else {
                        reason.unwrap_or("未连接").to_string()
                    };
                }
            }
            return;
        };

        let (peer_name, base_rx, base_tx, last_rx_delta, last_tx_delta, has_baseline, connected_at, dns_summary, mtu) = {
            let guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (
                guard.peer_device_name.clone(),
                guard.base_rx_bytes,
                guard.base_tx_bytes,
                guard.last_observed_rx_delta,
                guard.last_observed_tx_delta,
                guard.has_baseline_counters,
                guard.connected_at_utc,
                guard.dns_summary.clone(),
                guard.mtu,
            )
        };

        let mut final_rx = last_rx_delta;
        let mut final_tx = last_tx_delta;
        if has_baseline {
            let counters = ModemWifiDirectGoHost::try_get_traffic_counters(&session.local_p2p_ip)
                .or_else(|| {
                    ModemWifiDirectGoHost::try_get_traffic_counters_by_interface_index(
                        session.p2p_interface_index,
                    )
                });
            if let Some((cur_rx, cur_tx)) = counters {
                final_rx = final_rx.max((cur_rx - base_rx).max(0));
                final_tx = final_tx.max((cur_tx - base_tx).max(0));
            }
        }

        let duration = connected_at
            .and_then(|start| now_utc().duration_since(start).ok())
            .unwrap_or(Duration::ZERO);

        self.set_state(
            "disconnecting",
            &session.transport_mode,
            &session.peer_p2p_ip,
            &dns_summary,
            mtu,
            "正在断开通信共享并恢复网络…",
        );
        self.inner.route_manager.rollback();

        let summary = ModemSessionSummary {
            peer_device_name: peer_name,
            rx_bytes: final_rx,
            tx_bytes: final_tx,
            duration,
            reason: reason.map(|s| s.to_string()),
        };
        let handlers: Vec<DisconnectedHandler> = self
            .inner
            .disconnected_handlers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for handler in handlers {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(summary.clone())));
        }

        self.tear_down_session_async(session, true).await;
        self.trace("modem_disconnected");

        {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.state = "idle".to_string();
            guard.transport_mode.clear();
            guard.local_p2p_ip.clear();
            guard.peer_p2p_ip.clear();
            guard.peer_device_name.clear();
            guard.dns_summary.clear();
            guard.mtu = 0;
            guard.last_observed_rx_delta = 0;
            guard.last_observed_tx_delta = 0;
            guard.connected_at_utc = None;
            guard.has_baseline_counters = false;
            guard.message = if reason.map(|r| r.trim().is_empty()).unwrap_or(true) {
                "已断开通信共享".to_string()
            } else {
                reason.unwrap_or("已断开通信共享").to_string()
            };
        }
    }

    // ---- Transport connect helpers ---------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn try_connect_via_transport_async(
        &self,
        use_br: bool,
        go_host: ModemWifiDirectGoHost,
        go_info: ModemGoInfo,
        trust: &ModemTrustState,
        local_device_name: &str,
        derived_key: &[u8],
        local_uuid: &str,
        local_network_id: &str,
        ct: &CancellationToken,
    ) -> Result<Option<ActiveModemSession>, ServiceEngineError> {
        let transport_label = if use_br { "BR+P2P" } else { "LAN+P2P" };
        let result: Result<Option<ActiveModemSession>, ServiceEngineError> = async {
            let inbound = InboundSoftBusServer::new(
                local_uuid,
                self.inner
                    .trace
                    .clone()
                    .unwrap_or_else(|| Arc::new(|_| {})),
            );
            let auth_listener_std = std::net::TcpListener::bind(SocketAddr::from((
                Ipv4Addr::UNSPECIFIED,
                LOCAL_P2P_AUTH_PORT as u16,
            )))?;
            auth_listener_std.set_nonblocking(true)?;
            let auth_listener = tokio::net::TcpListener::from_std(auth_listener_std)?;

            let mut bg = BgGroup::new();
            inbound.start();

            let auth_seq = random_i32_range(1_000_000, 999_999_999) & !1;
            let p2p_link_ready: WaitCell<String> = WaitCell::new();
            let p2p_auth_accepted: WaitCell<String> = WaitCell::new();
            let verify_p2p: WaitCell<VerifyP2pReply> = WaitCell::new();
            let mut peer_p2p_mac = if trust.peer_p2p_mac.trim().is_empty() {
                unknown_mac_address()
            } else {
                trust.peer_p2p_mac.clone()
            };
            let mut peer_sta_session_port = 0i32;
            let mut peer_sta_ip = String::new();
            let mut local_lan_ip = go_info.go_ipv4.clone();

            let conn_tx_seq = Arc::new(AtomicI64::new(0));
            let br_client: Option<Arc<BluetoothRfcommClient>>;
            let mut br_guard: Option<RfcommDisposeGuard> = None;
            let mut lan_write: Option<OwnedWriteHalf> = None;

            if use_br {
                let Some(peer_bt_mac48) =
                    ModemTrustState::try_parse_mac48(Some(&trust.peer_bt_mac))
                else {
                    return Ok(None);
                };
                let local_bt_mac =
                    BluetoothRfcommClient::try_get_local_bluetooth_mac_async().await;
                let client = Arc::new(BluetoothRfcommClient::new());
                br_guard = Some(RfcommDisposeGuard::new(Arc::clone(&client)));
                let (rcancel, watcher) = bridge_cancel(ct);
                let connect_result = client
                    .connect_with_cancel(peer_bt_mac48, Duration::from_secs(10), Some(&rcancel))
                    .await;
                watcher.abort();
                connect_result.map_err(map_rfcomm_error)?;
                self.trace("modem_br_connected");

                let dev_id_cell: WaitCell<Vec<u8>> = WaitCell::new();
                let dev_info_cell: WaitCell<Vec<u8>> = WaitCell::new();
                let close_ack_cell: WaitCell<bool> = WaitCell::new();
                {
                    let client = Arc::clone(&client);
                    let bg_cancel = bg.token();
                    let dev_id_cell = dev_id_cell.clone();
                    let dev_info_cell = dev_info_cell.clone();
                    let close_ack_cell = close_ack_cell.clone();
                    let p2p_link_ready = p2p_link_ready.clone();
                    let verify_p2p = verify_p2p.clone();
                    let derived_key = derived_key.to_vec();
                    let trace = self.inner.trace.clone();
                    bg.push(tokio::task::spawn_blocking(move || {
                        let trace_tag = |tag: &str| {
                            if let Some(t) = &trace {
                                let _ = std::panic::catch_unwind(
                                    std::panic::AssertUnwindSafe(|| t(tag)),
                                );
                            }
                        };
                        loop {
                            if bg_cancel.is_cancelled() {
                                break;
                            }
                            let head = match client.read_exact(
                                softbus_modem_framing::CONN_HEAD_SIZE as i32,
                            ) {
                                Ok(head) => head,
                                Err(err) => {
                                    if !bg_cancel.is_cancelled() {
                                        trace_tag(&format!(
                                            "modem_br_closed:{}",
                                            describe_br_close(&err)
                                        ));
                                    }
                                    break;
                                }
                            };
                            let Some(conn) =
                                softbus_modem_framing::try_unpack_conn_header(&head)
                            else {
                                if !bg_cancel.is_cancelled() {
                                    trace_tag("modem_br_closed:bad_head");
                                }
                                break;
                            };
                            let payload = if conn.len == 0 {
                                Vec::new()
                            } else {
                                match client.read_exact(conn.len as i32) {
                                    Ok(p) => p,
                                    Err(err) => {
                                        if !bg_cancel.is_cancelled() {
                                            trace_tag(&format!(
                                                "modem_br_closed:{}",
                                                describe_br_close(&err)
                                            ));
                                        }
                                        break;
                                    }
                                }
                            };
                            if conn.module != softbus_modem_framing::MODULE_DEVICE_AUTH {
                                continue;
                            }
                            let Some((auth, body_slice)) =
                                softbus_modem_framing::try_unpack_auth_data(&payload)
                            else {
                                continue;
                            };
                            let body = body_slice.to_vec();
                            if auth.data_type == softbus_modem_framing::DATA_TYPE_DEVICE_ID
                                && auth.module == softbus_modem_framing::MODULE_TRUST_ENGINE
                            {
                                let _ = dev_id_cell.try_set(body);
                            } else if auth.data_type
                                == softbus_modem_framing::DATA_TYPE_DEVICE_INFO
                                && auth.module
                                    == softbus_modem_framing::MODULE_AUTH_CONNECTION
                            {
                                let _ = dev_info_cell.try_set(body);
                            } else if auth.data_type
                                == softbus_modem_framing::DATA_TYPE_CLOSE_ACK
                            {
                                let _ = close_ack_cell.try_set(true);
                            } else if auth.module == softbus_modem_framing::MODULE_P2P_LINK
                                && body.len() >= 32
                            {
                                handle_p2p_link_reply(&derived_key, &body, &p2p_link_ready);
                            } else if auth.module == softbus_modem_framing::MODULE_P2P_LISTEN
                                && body.len() >= 32
                            {
                                handle_verify_p2p_reply(&derived_key, &body, &verify_p2p);
                            }
                        }
                    }));
                }

                let dev_id_json = build_device_id_json(
                    "retAuthInfo",
                    local_uuid,
                    &trust.local_udid,
                    &go_info.go_ipv4,
                    trust.local_user_id,
                    trust.peer_access_user_sk_id,
                    derived_key,
                    &trust.local_account_id,
                )?;
                let mut body = dev_id_json.into_bytes();
                body.push(0);
                let frame = softbus_modem_framing::pack_br_auth_frame(
                    conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                    softbus_modem_framing::DATA_TYPE_DEVICE_ID,
                    softbus_modem_framing::MODULE_TRUST_ENGINE,
                    auth_seq as i64,
                    0,
                    &body,
                );
                client.send_all(&frame).map_err(map_rfcomm_error)?;

                let dev_id_reply =
                    wait_with_timeout(&dev_id_cell, Duration::from_secs(8), ct).await?;
                let Some(dev_id_reply) = dev_id_reply else {
                    return Ok(None);
                };
                if !verify_normalized_data_true(
                    derived_key,
                    &decode_null_trimmed_utf8(&dev_id_reply),
                ) {
                    return Ok(None);
                }

                let dev_info_json = build_device_info_json(
                    5,
                    local_device_name,
                    &trust.local_udid,
                    local_uuid,
                    local_network_id,
                    &go_info.go_ipv4,
                    &trust.local_account_id,
                    trust.local_user_id,
                    &local_bt_mac,
                    &go_info.go_mac,
                    &unknown_mac_address(),
                );
                let mut dev_info_bytes = dev_info_json.into_bytes();
                dev_info_bytes.push(0);
                let enc_dev_info = SoftBusModemCrypto::encrypt_with_key_index(
                    derived_key,
                    auth_seq,
                    &dev_info_bytes,
                )
                .map_err(map_modem_error)?;
                let frame = softbus_modem_framing::pack_br_auth_frame(
                    conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                    softbus_modem_framing::DATA_TYPE_DEVICE_INFO,
                    softbus_modem_framing::MODULE_AUTH_CONNECTION,
                    auth_seq as i64,
                    0,
                    &enc_dev_info,
                );
                client.send_all(&frame).map_err(map_rfcomm_error)?;

                let dev_info_reply =
                    wait_with_timeout(&dev_info_cell, Duration::from_secs(8), ct).await?;
                let Some(dev_info_reply) = dev_info_reply else {
                    return Ok(None);
                };
                let (plain_info, _) =
                    SoftBusModemCrypto::decrypt_with_key_index(derived_key, &dev_info_reply)
                        .map_err(map_modem_error)?;
                let peer_dev_info_json = decode_null_trimmed_utf8(&plain_info);
                if let Some(p2p_mac) =
                    try_get_json_string(&peer_dev_info_json, "P2P_MAC_ADDR")
                {
                    peer_p2p_mac = p2p_mac;
                }
                let frame = softbus_modem_framing::pack_br_auth_frame(
                    conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                    softbus_modem_framing::DATA_TYPE_CLOSE_ACK,
                    0,
                    auth_seq as i64,
                    0,
                    &[0x00],
                );
                client.send_all(&frame).map_err(map_rfcomm_error)?;
                let _ = wait_with_timeout(
                    &close_ack_cell,
                    Duration::from_millis(1500),
                    ct,
                )
                .await?;
                br_client = Some(client);
            } else {
                let stream = tokio::select! {
                    result = tokio::time::timeout(
                        Duration::from_secs(5),
                        TcpStream::connect((
                            trust.peer_last_lan_ip.as_str(),
                            trust.peer_last_lan_port as u16,
                        )),
                    ) => match result {
                        Ok(res) => res?,
                        Err(_) => return Err(ServiceEngineError::Cancelled),
                    },
                    _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
                };
                let local_addr = stream.local_addr()?.ip();
                let local_addr = match local_addr {
                    IpAddr::V6(v6) => v6
                        .to_ipv4_mapped()
                        .map(IpAddr::V4)
                        .unwrap_or(IpAddr::V6(v6)),
                    other => other,
                };
                local_lan_ip = local_addr.to_string();
                peer_sta_ip = trust.peer_last_lan_ip.clone();
                let (read_half, mut write_half) = stream.into_split();

                let dev_id_json = build_device_id_json(
                    "getAuthInfo",
                    local_uuid,
                    &trust.local_udid,
                    &local_lan_ip,
                    trust.local_user_id,
                    trust.peer_access_user_sk_id,
                    derived_key,
                    &trust.local_account_id,
                )?;
                let mut body = dev_id_json.into_bytes();
                body.push(0);
                send_conn_frame_writer(
                    &mut write_half,
                    softbus_modem_framing::MODULE_TRUST_ENGINE,
                    auth_seq as i64,
                    0,
                    &body,
                    ct,
                )
                .await?;

                let mut read_half = read_half;
                let dev_id_frame = read_conn_frame_timed(
                    &mut read_half,
                    Some(Duration::from_secs(8)),
                    ct,
                )
                .await;
                let Some(dev_id_frame) = dev_id_frame else {
                    return Ok(None);
                };
                if dev_id_frame.module != softbus_modem_framing::MODULE_TRUST_ENGINE {
                    return Ok(None);
                }
                if !verify_normalized_data_true(
                    derived_key,
                    &decode_null_trimmed_utf8(&dev_id_frame.payload),
                ) {
                    return Ok(None);
                }

                let dev_info_json = build_device_info_json(
                    1,
                    local_device_name,
                    &trust.local_udid,
                    local_uuid,
                    local_network_id,
                    &local_lan_ip,
                    &trust.local_account_id,
                    trust.local_user_id,
                    &unknown_mac_address(),
                    &unknown_mac_address(),
                    &unknown_mac_address(),
                );
                let mut dev_info_bytes = dev_info_json.into_bytes();
                dev_info_bytes.push(0);
                let enc_dev_info = SoftBusModemCrypto::encrypt_with_key_index(
                    derived_key,
                    auth_seq,
                    &dev_info_bytes,
                )
                .map_err(map_modem_error)?;
                send_conn_frame_writer(
                    &mut write_half,
                    softbus_modem_framing::MODULE_AUTH_CONNECTION,
                    auth_seq as i64,
                    0,
                    &enc_dev_info,
                    ct,
                )
                .await?;

                let deadline = Instant::now() + Duration::from_secs(8);
                let mut dev_info_frame: Option<ConnFrame> = None;
                while Instant::now() < deadline {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let frame =
                        read_conn_frame_timed(&mut read_half, Some(remaining), ct).await;
                    let Some(frame) = frame else {
                        break;
                    };
                    if frame.module == softbus_modem_framing::MODULE_AUTH_CONNECTION {
                        dev_info_frame = Some(frame);
                        break;
                    }
                }
                let Some(dev_info_frame) = dev_info_frame else {
                    return Ok(None);
                };
                let (plain_info, _) = SoftBusModemCrypto::decrypt_with_key_index(
                    derived_key,
                    &dev_info_frame.payload,
                )
                .map_err(map_modem_error)?;
                let peer_dev_info_json = decode_null_trimmed_utf8(&plain_info);
                peer_sta_session_port =
                    try_get_json_int32(&peer_dev_info_json, "SESSION_PORT").unwrap_or(40741);
                if let Some(p2p_mac) =
                    try_get_json_string(&peer_dev_info_json, "P2P_MAC_ADDR")
                {
                    peer_p2p_mac = p2p_mac;
                }

                {
                    let bg_cancel = bg.token();
                    let p2p_link_ready = p2p_link_ready.clone();
                    let verify_p2p = verify_p2p.clone();
                    let derived_key = derived_key.to_vec();
                    bg.push(tokio::spawn(async move {
                        let mut read_half = read_half;
                        while !bg_cancel.is_cancelled() {
                            let frame = read_conn_frame_timed(
                                &mut read_half,
                                None,
                                &bg_cancel,
                            )
                            .await;
                            let Some(frame) = frame else {
                                break;
                            };
                            if frame.payload.len() < 32 {
                                continue;
                            }
                            if frame.module == softbus_modem_framing::MODULE_P2P_LINK {
                                handle_p2p_link_reply(
                                    &derived_key,
                                    &frame.payload,
                                    &p2p_link_ready,
                                );
                            } else if frame.module
                                == softbus_modem_framing::MODULE_P2P_LISTEN
                            {
                                handle_verify_p2p_reply(
                                    &derived_key,
                                    &frame.payload,
                                    &verify_p2p,
                                );
                            }
                        }
                    }));
                }
                br_client = None;
                lan_write = Some(write_half);
            }

            inbound.attach_auth(auth_seq, derived_key);

            // Accept loop for the 40744 P2P auth TCP socket from the phone.
            {
                let bg_cancel = bg.token();
                let p2p_auth_accepted = p2p_auth_accepted.clone();
                bg.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = bg_cancel.cancelled() => break,
                            accepted = auth_listener.accept() => {
                                let Ok((incoming, peer_addr)) = accepted else { break };
                                let _ = p2p_auth_accepted.try_set(peer_addr.ip().to_string());
                                let drain_cancel = bg_cancel.clone();
                                let _ = tokio::spawn(async move {
                                    let (mut read_half, _write_half) = incoming.into_split();
                                    loop {
                                        if drain_cancel.is_cancelled() {
                                            return;
                                        }
                                        match read_conn_frame_timed(
                                            &mut read_half,
                                            None,
                                            &drain_cancel,
                                        )
                                        .await
                                        {
                                            Some(_) => continue,
                                            None => return,
                                        }
                                    }
                                });
                            }
                        }
                    }
                }));
            }

            let p2p_req_json = softbus_modem_framing::build_p2p_conn_v1_request_json(
                &go_info.go_mac,
                &peer_p2p_mac,
                &go_info.go_ipv4,
                LOCAL_P2P_AUTH_PORT,
                &go_info.ssid,
                &go_info.passphrase,
                go_info.frequency_mhz,
            );
            let enc_p2p_req = SoftBusModemCrypto::encrypt_with_key_index(
                derived_key,
                auth_seq,
                p2p_req_json.as_bytes(),
            )
            .map_err(map_modem_error)?;
            if use_br {
                let client = br_client.as_ref().expect("br client");
                let frame = softbus_modem_framing::pack_br_auth_frame(
                    conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                    softbus_modem_framing::DATA_TYPE_CONNECTION,
                    softbus_modem_framing::MODULE_P2P_LINK,
                    1,
                    0,
                    &enc_p2p_req,
                );
                client.send_all(&frame).map_err(map_rfcomm_error)?;
            } else {
                let writer = lan_write.as_mut().expect("lan writer");
                send_conn_frame_writer(
                    writer,
                    softbus_modem_framing::MODULE_P2P_LINK,
                    1,
                    0,
                    &enc_p2p_req,
                    ct,
                )
                .await?;
            }

            let peer_p2p_ip =
                wait_with_timeout(&p2p_link_ready, Duration::from_secs(10), ct).await?;
            let Some(peer_p2p_ip) = peer_p2p_ip.filter(|ip| !ip.trim().is_empty()) else {
                self.trace("modem_stage_fail:p2p_link_timeout");
                return Ok(None);
            };
            self.trace("modem_p2p_link_ready");

            if wait_with_timeout(&p2p_auth_accepted, Duration::from_secs(4), ct)
                .await?
                .is_some()
            {
                delay_ct(Duration::from_millis(300), ct).await?;
            }

            let verify_json = softbus_modem_framing::build_verify_p2p_request_json(
                &go_info.go_ipv4,
                LOCAL_SESSION_PORT,
                &peer_p2p_ip,
            );
            let enc_verify = SoftBusModemCrypto::encrypt_with_key_index(
                derived_key,
                auth_seq,
                verify_json.as_bytes(),
            )
            .map_err(map_modem_error)?;
            if use_br {
                let client = br_client.as_ref().expect("br client");
                let frame = softbus_modem_framing::pack_br_auth_frame(
                    conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                    softbus_modem_framing::DATA_TYPE_CONNECTION,
                    softbus_modem_framing::MODULE_P2P_LISTEN,
                    2,
                    0,
                    &enc_verify,
                );
                client.send_all(&frame).map_err(map_rfcomm_error)?;
            } else {
                let writer = lan_write.as_mut().expect("lan writer");
                send_conn_frame_writer(
                    writer,
                    softbus_modem_framing::MODULE_P2P_LISTEN,
                    2,
                    0,
                    &enc_verify,
                    ct,
                )
                .await?;
            }

            let verify_reply =
                wait_with_timeout(&verify_p2p, Duration::from_secs(6), ct).await?;
            if use_br
                && match &verify_reply {
                    None => true,
                    Some(reply) => {
                        reply.err_code != 0
                            || reply
                                .p2p_ip
                                .as_deref()
                                .map(|ip| ip.trim().is_empty())
                                .unwrap_or(true)
                            || reply.p2p_port <= 0
                    }
                }
            {
                self.trace(&match &verify_reply {
                    None => "modem_stage_fail:verify_p2p:timeout".to_string(),
                    Some(reply) => {
                        format!("modem_stage_fail:verify_p2p:err={}", reply.err_code)
                    }
                });
                return Ok(None);
            }

            let tdc_open_flags = if use_br {
                softbus_modem_framing::FLAG_BR
            } else {
                softbus_modem_framing::FLAG_REQUEST
            };
            let signal_ip = if use_br {
                verify_reply
                    .as_ref()
                    .and_then(|r| r.p2p_ip.clone())
                    .unwrap_or_default()
            } else {
                peer_sta_ip.clone()
            };
            let signal_port = if use_br {
                verify_reply.as_ref().map(|r| r.p2p_port).unwrap_or(0)
            } else {
                peer_sta_session_port
            };
            let signal_route_type = if use_br {
                softbus_modem_framing::ROUTE_TYPE_WIFI_P2P
            } else {
                softbus_modem_framing::ROUTE_TYPE_WIFI_STA
            };
            let signal_bind = if use_br {
                Some(IpAddr::V4(GO_BIND_ADDRESS))
            } else {
                None
            };
            let has_valid_verify = verify_reply
                .as_ref()
                .map(|r| {
                    r.err_code == 0
                        && r.p2p_port > 0
                        && r.p2p_ip
                            .as_deref()
                            .map(|ip| !ip.trim().is_empty())
                            .unwrap_or(false)
                })
                .unwrap_or(false);
            let user_ip = if has_valid_verify {
                verify_reply.as_ref().and_then(|r| r.p2p_ip.clone())
            } else if !use_br {
                Some(peer_sta_ip.clone())
            } else {
                None
            };
            let user_port = if has_valid_verify {
                verify_reply.as_ref().map(|r| r.p2p_port).unwrap_or(0)
            } else {
                peer_sta_session_port
            };
            let user_route_type = if has_valid_verify {
                softbus_modem_framing::ROUTE_TYPE_WIFI_P2P
            } else {
                softbus_modem_framing::ROUTE_TYPE_WIFI_STA
            };
            let user_open_flags = if has_valid_verify {
                tdc_open_flags
            } else {
                softbus_modem_framing::FLAG_REQUEST
            };
            let user_bind = if has_valid_verify {
                Some(IpAddr::V4(GO_BIND_ADDRESS))
            } else {
                None
            };

            let dmodem = self
                .run_dmodem_handshake_async(
                    derived_key,
                    auth_seq,
                    local_uuid,
                    &go_info.go_ipv4,
                    &signal_ip,
                    signal_port,
                    signal_route_type,
                    tdc_open_flags,
                    signal_bind,
                    user_ip.as_deref(),
                    user_port,
                    user_route_type,
                    user_open_flags,
                    user_bind,
                    &mut bg,
                    ct,
                )
                .await?;
            let Some(dmodem) = dmodem else {
                return Ok(None);
            };

            let next_br_conn_seq: Option<Arc<dyn Fn() -> i64 + Send + Sync>> = if use_br {
                let seq = Arc::clone(&conn_tx_seq);
                Some(Arc::new(move || seq.fetch_add(2, Ordering::SeqCst) + 2))
            } else {
                None
            };

            if let Some(guard) = br_guard.as_mut() {
                guard.disarm();
            }
            Ok(Some(ActiveModemSession {
                transport_mode: transport_label.to_string(),
                local_p2p_ip: go_info.go_ipv4.clone(),
                local_p2p_mac: go_info.go_mac.clone(),
                p2p_interface_index: go_info.interface_index,
                p2p_interface_name: go_info.interface_name.clone(),
                peer_p2p_ip,
                cell_info: dmodem.cell_info.clone(),
                go_host: Some(crate::SendWrapper::new(go_host)),
                gc_client: None,
                derived_key: derived_key.to_vec(),
                auth_seq,
                next_br_conn_seq,
                inbound: Some(inbound),
                br_client,
                lan_stream: lan_write,
                p2p_auth_stream: None,
                ch_manual: Some(dmodem.ch_manual),
                ch_signal: Some(dmodem.ch_signal),
                ch_user: Some(dmodem.ch_user),
                bg_group: bg,
                remote_callback: dmodem.remote_callback,
                low_latency_guard: Mutex::new(None),
            }))
        }
        .await;

        match result {
            Ok(session) => Ok(session),
            Err(err) if err.is_cancelled() && ct.is_cancelled() => Err(err),
            Err(err) => {
                self.trace(&format!(
                    "modem_connect_failed:{}:{}",
                    transport_label,
                    describe_error_for_trace(&err)
                ));
                Ok(None)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_connect_as_gc_via_br_async(
        &self,
        trust: &ModemTrustState,
        local_device_name: &str,
        derived_key: &[u8],
        local_uuid: &str,
        local_network_id: &str,
        ct: &CancellationToken,
    ) -> Result<Option<ActiveModemSession>, ServiceEngineError> {
        let transport_label = "BR+P2P-GC";
        let Some(peer_bt_mac48) = ModemTrustState::try_parse_mac48(Some(&trust.peer_bt_mac))
        else {
            return Ok(None);
        };
        let Some(wlan_adapter) = ModemWifiDirectGcClient::try_get_primary_wlan_adapter() else {
            self.trace("modem_stage_fail:no_wlan_adapter");
            return Ok(None);
        };

        let result: Result<Option<ActiveModemSession>, ServiceEngineError> = async {
            let inbound = InboundSoftBusServer::new(
                local_uuid,
                self.inner
                    .trace
                    .clone()
                    .unwrap_or_else(|| Arc::new(|_| {})),
            );
            let auth_listener_std = std::net::TcpListener::bind(SocketAddr::from((
                Ipv4Addr::UNSPECIFIED,
                LOCAL_P2P_AUTH_PORT as u16,
            )))?;
            auth_listener_std.set_nonblocking(true)?;
            let auth_listener = tokio::net::TcpListener::from_std(auth_listener_std)?;
            let gc_client = ModemWifiDirectGcClient::new();
            let mut bg = BgGroup::new();

            inbound.start();
            let local_bt_mac = BluetoothRfcommClient::try_get_local_bluetooth_mac_async().await;
            let auth_seq = random_i32_range(1_000_000, 999_999_999) & !1;
            let conn_tx_seq = Arc::new(AtomicI64::new(0));

            let br_client = Arc::new(BluetoothRfcommClient::new());
            let mut br_guard = RfcommDisposeGuard::new(Arc::clone(&br_client));
            {
                let (rcancel, watcher) = bridge_cancel(ct);
                let result = br_client
                    .connect_with_cancel(peer_bt_mac48, Duration::from_secs(10), Some(&rcancel))
                    .await;
                watcher.abort();
                result.map_err(map_rfcomm_error)?;
            }
            self.trace("modem_br_connected:gc");

            let dev_id_cell: WaitCell<Vec<u8>> = WaitCell::new();
            let dev_info_cell: WaitCell<Vec<u8>> = WaitCell::new();
            let close_ack_cell: WaitCell<bool> = WaitCell::new();
            let go_offer_cell: WaitCell<P2pGoOffer> = WaitCell::new();
            let verify_slot: Arc<Mutex<Arc<WaitCell<VerifyP2pReply>>>> =
                Arc::new(Mutex::new(Arc::new(WaitCell::new())));

            {
                let br_client = Arc::clone(&br_client);
                let bg_cancel = bg.token();
                let dev_id_cell = dev_id_cell.clone();
                let dev_info_cell = dev_info_cell.clone();
                let close_ack_cell = close_ack_cell.clone();
                let go_offer_cell = go_offer_cell.clone();
                let verify_slot = Arc::clone(&verify_slot);
                let derived_key = derived_key.to_vec();
                let trace = self.inner.trace.clone();
                bg.push(tokio::task::spawn_blocking(move || {
                    let br_rx_logged = AtomicI32::new(0);
                    let trace_tag = |tag: &str| {
                        if let Some(t) = &trace {
                            let _ = std::panic::catch_unwind(
                                std::panic::AssertUnwindSafe(|| t(tag)),
                            );
                        }
                    };
                    loop {
                        if bg_cancel.is_cancelled() {
                            break;
                        }
                        let head = match br_client
                            .read_exact(softbus_modem_framing::CONN_HEAD_SIZE as i32)
                        {
                            Ok(head) => head,
                            Err(err) => {
                                if !bg_cancel.is_cancelled() {
                                    trace_tag(&format!(
                                        "modem_br_closed:{}",
                                        describe_br_close(&err)
                                    ));
                                }
                                break;
                            }
                        };
                        let Some(conn) =
                            softbus_modem_framing::try_unpack_conn_header(&head)
                        else {
                            if !bg_cancel.is_cancelled() {
                                trace_tag("modem_br_closed:bad_head");
                            }
                            break;
                        };
                        let payload = if conn.len == 0 {
                            Vec::new()
                        } else {
                            match br_client.read_exact(conn.len as i32) {
                                Ok(p) => p,
                                Err(err) => {
                                    if !bg_cancel.is_cancelled() {
                                        trace_tag(&format!(
                                            "modem_br_closed:{}",
                                            describe_br_close(&err)
                                        ));
                                    }
                                    break;
                                }
                            }
                        };
                        if conn.module != softbus_modem_framing::MODULE_DEVICE_AUTH {
                            if br_rx_logged.fetch_add(1, Ordering::SeqCst) < 50 {
                                trace_tag(&format!(
                                    "modem_br_rx:mod={},flag={},len={}",
                                    conn.module, conn.flag, conn.len
                                ));
                            }
                            continue;
                        }
                        let Some((auth, body_slice)) =
                            softbus_modem_framing::try_unpack_auth_data(&payload)
                        else {
                            if br_rx_logged.fetch_add(1, Ordering::SeqCst) < 50 {
                                trace_tag(&format!(
                                    "modem_br_rx_bad_auth:len={}",
                                    conn.len
                                ));
                            }
                            continue;
                        };
                        let body = body_slice.to_vec();
                        if auth.data_type == softbus_modem_framing::DATA_TYPE_DEVICE_ID
                            && auth.module == softbus_modem_framing::MODULE_TRUST_ENGINE
                        {
                            let _ = dev_id_cell.try_set(body);
                        } else if auth.data_type
                            == softbus_modem_framing::DATA_TYPE_DEVICE_INFO
                            && auth.module == softbus_modem_framing::MODULE_AUTH_CONNECTION
                        {
                            let _ = dev_info_cell.try_set(body);
                        } else if auth.data_type
                            == softbus_modem_framing::DATA_TYPE_CLOSE_ACK
                        {
                            let _ = close_ack_cell.try_set(true);
                        } else if auth.module == softbus_modem_framing::MODULE_P2P_LINK
                            && body.len() >= 32
                        {
                            let already_offered = go_offer_cell.is_completed();
                            handle_p2p_go_offer_reply(&derived_key, &body, &go_offer_cell);
                            if already_offered
                                && br_rx_logged.fetch_add(1, Ordering::SeqCst) < 50
                            {
                                let mut cmd: Option<i32> = None;
                                if let Ok((plain, _)) =
                                    SoftBusModemCrypto::decrypt_with_key_index(
                                        &derived_key,
                                        &body,
                                    )
                                {
                                    let text = decode_null_trimmed_utf8(&plain);
                                    cmd = try_get_json_int32(&text, "KEY_COMMAND_TYPE");
                                }
                                trace_tag(&format!(
                                    "modem_br_p2p_link_rx:cmd={},alen={}",
                                    cmd.map(|v| v.to_string())
                                        .unwrap_or_else(|| "na".to_string()),
                                    auth.len
                                ));
                            }
                        } else if auth.module == softbus_modem_framing::MODULE_P2P_LISTEN
                            && body.len() >= 32
                        {
                            let current = verify_slot
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .clone();
                            handle_verify_p2p_reply(&derived_key, &body, &current);
                        } else if br_rx_logged.fetch_add(1, Ordering::SeqCst) < 50 {
                            trace_tag(&format!(
                                "modem_br_auth_rx:dt=0x{:08X},amod={},flag={},alen={}",
                                auth.data_type, auth.module, auth.flag, auth.len
                            ));
                        }
                    }
                }));
            }

            let dev_id_json = build_device_id_json(
                "retAuthInfo",
                local_uuid,
                &trust.local_udid,
                "0.0.0.0",
                trust.local_user_id,
                trust.peer_access_user_sk_id,
                derived_key,
                &trust.local_account_id,
            )?;
            let mut body = dev_id_json.into_bytes();
            body.push(0);
            let frame = softbus_modem_framing::pack_br_auth_frame(
                conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                softbus_modem_framing::DATA_TYPE_DEVICE_ID,
                softbus_modem_framing::MODULE_TRUST_ENGINE,
                auth_seq as i64,
                0,
                &body,
            );
            br_client.send_all(&frame).map_err(map_rfcomm_error)?;

            let dev_id_reply =
                wait_with_timeout(&dev_id_cell, Duration::from_secs(8), ct).await?;
            let Some(dev_id_reply) = dev_id_reply else {
                self.trace("modem_stage_fail:gc_dev_id_auth");
                return Ok(None);
            };
            if !verify_normalized_data_true(
                derived_key,
                &decode_null_trimmed_utf8(&dev_id_reply),
            ) {
                self.trace("modem_stage_fail:gc_dev_id_auth");
                return Ok(None);
            }

            let dev_info_json = build_device_info_json(
                5,
                local_device_name,
                &trust.local_udid,
                local_uuid,
                local_network_id,
                "0.0.0.0",
                &trust.local_account_id,
                trust.local_user_id,
                &local_bt_mac,
                &wlan_adapter.mac,
                &unknown_mac_address(),
            );
            let mut dev_info_bytes = dev_info_json.into_bytes();
            dev_info_bytes.push(0);
            let enc_dev_info = SoftBusModemCrypto::encrypt_with_key_index(
                derived_key,
                auth_seq,
                &dev_info_bytes,
            )
            .map_err(map_modem_error)?;
            let frame = softbus_modem_framing::pack_br_auth_frame(
                conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                softbus_modem_framing::DATA_TYPE_DEVICE_INFO,
                softbus_modem_framing::MODULE_AUTH_CONNECTION,
                auth_seq as i64,
                0,
                &enc_dev_info,
            );
            br_client.send_all(&frame).map_err(map_rfcomm_error)?;

            let dev_info_reply =
                wait_with_timeout(&dev_info_cell, Duration::from_secs(8), ct).await?;
            if dev_info_reply.is_none() {
                self.trace("modem_stage_fail:gc_dev_info_timeout");
                return Ok(None);
            }

            let frame = softbus_modem_framing::pack_br_auth_frame(
                conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                softbus_modem_framing::DATA_TYPE_CLOSE_ACK,
                0,
                auth_seq as i64,
                0,
                &[0x00],
            );
            br_client.send_all(&frame).map_err(map_rfcomm_error)?;
            let _ = wait_with_timeout(&close_ack_cell, Duration::from_millis(1500), ct)
                .await?;

            inbound.attach_auth(auth_seq, derived_key);

            {
                let bg_cancel = bg.token();
                let p2p_link_ready: WaitCell<String> = WaitCell::new();
                let p2p_auth_accepted: WaitCell<String> = WaitCell::new();
                let _ = (p2p_link_ready, p2p_auth_accepted);
                bg.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = bg_cancel.cancelled() => break,
                            accepted = auth_listener.accept() => {
                                let Ok((incoming, _)) = accepted else { break };
                                let drain_cancel = bg_cancel.clone();
                                let _ = tokio::spawn(async move {
                                    let (mut read_half, _write_half) = incoming.into_split();
                                    loop {
                                        if drain_cancel.is_cancelled() {
                                            return;
                                        }
                                        if read_conn_frame_timed(
                                            &mut read_half,
                                            None,
                                            &drain_cancel,
                                        )
                                        .await
                                        .is_none()
                                        {
                                            return;
                                        }
                                    }
                                });
                            }
                        }
                    }
                }));
            }

            let gc_req_json = softbus_modem_framing::build_p2p_conn_v1_gc_request_json(
                &wlan_adapter.mac,
                -1,
                None,
            );
            let enc_gc_req = SoftBusModemCrypto::encrypt_with_key_index(
                derived_key,
                auth_seq,
                gc_req_json.as_bytes(),
            )
            .map_err(map_modem_error)?;
            let frame = softbus_modem_framing::pack_br_auth_frame(
                conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                softbus_modem_framing::DATA_TYPE_CONNECTION,
                softbus_modem_framing::MODULE_P2P_LINK,
                1,
                0,
                &enc_gc_req,
            );
            br_client.send_all(&frame).map_err(map_rfcomm_error)?;
            self.trace("modem_gc_offer_requested");

            let go_offer =
                wait_with_timeout(&go_offer_cell, Duration::from_secs(15), ct).await?;
            let Some(go_offer) = go_offer else {
                self.trace("modem_stage_fail:phone_go_offer_timeout");
                return Ok(None);
            };
            self.trace(&format!(
                "modem_gc_offer_ok:freq={},dhcp={}",
                go_offer.frequency_mhz,
                csharp_bool(go_offer.expect_dhcp)
            ));

            self.set_state(
                "connecting",
                transport_label,
                "",
                "",
                0,
                "正在断开当前其他热点并连接手机…",
            );
            {
                let (rcancel, watcher) = bridge_cancel(ct);
                let disconnect_result = ModemWifiDirectGcClient::disconnect_active_wlan_async_with_cancel(
                    Duration::from_secs(3),
                    Some(&rcancel),
                )
                .await;
                watcher.abort();
                match disconnect_result {
                    Ok(count) => {
                        if count > 0 {
                            self.trace(&format!(
                                "modem_wlan_disconnected_other:count={}",
                                count
                            ));
                        }
                    }
                    Err(GcError::Cancelled) if ct.is_cancelled() => {
                        return Err(ServiceEngineError::Cancelled);
                    }
                    Err(err) => return Err(map_gc_error(err)),
                }
            }

            let gc_info: ModemGcInfo = {
                let (rcancel, watcher) = bridge_cancel(ct);
                let result = gc_client
                    .connect_with_cancel(
                        &go_offer.ssid,
                        &go_offer.passphrase,
                        &go_offer.go_ip,
                        Some(go_offer.gc_ip.as_str()),
                        go_offer.expect_dhcp,
                        Duration::from_secs(20),
                        Some(&rcancel),
                    )
                    .await;
                watcher.abort();
                match result {
                    Ok(info) => {
                        self.trace(&format!(
                            "modem_gc_wifi_connected:ip={},static={},tempProfile={}",
                            info.local_ipv4,
                            csharp_bool(info.used_static_ip),
                            csharp_bool(info.used_temporary_profile)
                        ));
                        info
                    }
                    Err(GcError::Cancelled) if ct.is_cancelled() => {
                        return Err(ServiceEngineError::Cancelled);
                    }
                    Err(err) => {
                        self.trace(&format!(
                            "modem_stage_fail:gc_wifi_connect_failed:{}",
                            map_gc_error(err).type_name()
                        ));
                        try_send_br_p2p_disconnect(
                            &br_client,
                            derived_key,
                            auth_seq,
                            &wlan_adapter.mac,
                            &conn_tx_seq,
                        )
                        .await;
                        return Ok(None);
                    }
                }
            };

            let mut p2p_auth_read: Option<OwnedReadHalf> = None;
            let mut p2p_auth_write: Option<OwnedWriteHalf> = None;
            if go_offer.go_port > 0 {
                let p2p_auth = self
                    .try_complete_p2p_auth_handshake_async(
                        &go_offer.go_ip,
                        go_offer.go_port,
                        &gc_info.local_ipv4,
                        &wlan_adapter.mac,
                        &local_bt_mac,
                        trust,
                        local_device_name,
                        derived_key,
                        local_uuid,
                        local_network_id,
                        ct,
                    )
                    .await?;
                if let Some((read_half, write_half)) = p2p_auth {
                    p2p_auth_read = Some(read_half);
                    p2p_auth_write = Some(write_half);
                    let read_half = p2p_auth_read.take().expect("p2p read half");
                    let bg_cancel = bg.token();
                    let trace = self.inner.trace.clone();
                    bg.push(tokio::spawn(async move {
                        let p2p_rx_logged = AtomicI32::new(0);
                        let mut read_half = read_half;
                        loop {
                            if bg_cancel.is_cancelled() {
                                return;
                            }
                            let (frame, close_reason) =
                                read_conn_frame_detailed(&mut read_half, &bg_cancel).await;
                            let Some(frame) = frame else {
                                if !bg_cancel.is_cancelled() {
                                    if let Some(t) = &trace {
                                        let _ = std::panic::catch_unwind(
                                            std::panic::AssertUnwindSafe(|| {
                                                t(&format!(
                                                    "modem_p2p_auth_closed:{}",
                                                    close_reason
                                                        .clone()
                                                        .unwrap_or_else(|| "unknown".to_string())
                                                ));
                                            }),
                                        );
                                    }
                                }
                                return;
                            };
                            if p2p_rx_logged.fetch_add(1, Ordering::SeqCst) < 50 {
                                if let Some(t) = &trace {
                                    let line = if frame.module
                                        == softbus_modem_framing::MODULE_DEVICE_AUTH
                                        && softbus_modem_framing::try_unpack_auth_data(
                                            &frame.payload,
                                        )
                                        .map(|(a, _)| a)
                                        .is_some()
                                    {
                                        let (rx_auth, _) =
                                            softbus_modem_framing::try_unpack_auth_data(
                                                &frame.payload,
                                            )
                                            .unwrap();
                                        format!(
                                            "modem_p2p_auth_rx:mod={},flag={},len={},dt=0x{:08X},amod={},alen={}",
                                            frame.module,
                                            frame.flag,
                                            frame.payload.len(),
                                            rx_auth.data_type,
                                            rx_auth.module,
                                            rx_auth.len
                                        )
                                    } else {
                                        format!(
                                            "modem_p2p_auth_rx:mod={},flag={},len={}",
                                            frame.module,
                                            frame.flag,
                                            frame.payload.len()
                                        )
                                    };
                                    let _ = std::panic::catch_unwind(
                                        std::panic::AssertUnwindSafe(|| t(&line)),
                                    );
                                }
                            }
                        }
                    }));
                    delay_ct(Duration::from_millis(250), ct).await?;
                }
            }

            let mut verify_candidates: Vec<String> = Vec::new();
            if !go_offer.gc_ip.trim().is_empty() {
                verify_candidates.push(go_offer.gc_ip.trim().to_string());
            }
            if !verify_candidates
                .iter()
                .any(|ip| ip == &gc_info.local_ipv4)
            {
                verify_candidates.push(gc_info.local_ipv4.clone());
            }

            let mut verify_reply: Option<VerifyP2pReply> = None;
            let mut verify_seq = 2i64;
            for candidate_ip in verify_candidates {
                let attempt_cell: Arc<WaitCell<VerifyP2pReply>> = Arc::new(WaitCell::new());
                *verify_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                    Arc::clone(&attempt_cell);
                let verify_json = softbus_modem_framing::build_verify_p2p_request_json(
                    &candidate_ip,
                    LOCAL_SESSION_PORT,
                    &go_offer.go_ip,
                );
                let enc_verify = SoftBusModemCrypto::encrypt_with_key_index(
                    derived_key,
                    auth_seq,
                    verify_json.as_bytes(),
                )
                .map_err(map_modem_error)?;
                let frame = softbus_modem_framing::pack_br_auth_frame(
                    conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
                    softbus_modem_framing::DATA_TYPE_CONNECTION,
                    softbus_modem_framing::MODULE_P2P_LISTEN,
                    verify_seq,
                    0,
                    &enc_verify,
                );
                verify_seq += 1;
                br_client.send_all(&frame).map_err(map_rfcomm_error)?;

                let reply =
                    wait_with_timeout(&attempt_cell, Duration::from_secs(8), ct).await?;
                let Some(reply) = reply else {
                    verify_reply = None;
                    break;
                };
                let success = reply.err_code == 0
                    && reply.p2p_port > 0
                    && reply
                        .p2p_ip
                        .as_deref()
                        .map(|ip| !ip.trim().is_empty())
                        .unwrap_or(false);
                verify_reply = Some(reply);
                if success {
                    break;
                }
            }

            let has_valid_verify = verify_reply
                .as_ref()
                .map(|r| {
                    r.err_code == 0
                        && r.p2p_port > 0
                        && r.p2p_ip
                            .as_deref()
                            .map(|ip| !ip.trim().is_empty())
                            .unwrap_or(false)
                })
                .unwrap_or(false);
            if !has_valid_verify {
                self.trace(&match &verify_reply {
                    None => "modem_stage_fail:gc_verify_p2p:timeout".to_string(),
                    Some(reply) => {
                        format!("modem_stage_fail:gc_verify_p2p:err={}", reply.err_code)
                    }
                });
                try_send_br_p2p_disconnect(
                    &br_client,
                    derived_key,
                    auth_seq,
                    &wlan_adapter.mac,
                    &conn_tx_seq,
                )
                .await;
                return Ok(None);
            }
            let verify_reply = verify_reply.expect("valid verify reply");
            self.trace(&format!(
                "modem_gc_verify_p2p_ok:port={}",
                verify_reply.p2p_port
            ));

            let local_bind_ip: IpAddr = gc_info
                .local_ipv4
                .parse::<Ipv4Addr>()
                .map(IpAddr::V4)
                .map_err(|_| {
                    ServiceEngineError::Argument(
                        "Local GC IPv4 address is invalid.".to_string(),
                    )
                })?;
            let verify_p2p_ip = verify_reply.p2p_ip.clone().unwrap_or_default();
            let dmodem = self
                .run_dmodem_handshake_async(
                    derived_key,
                    auth_seq,
                    local_uuid,
                    &gc_info.local_ipv4,
                    &verify_p2p_ip,
                    verify_reply.p2p_port,
                    softbus_modem_framing::ROUTE_TYPE_WIFI_P2P,
                    softbus_modem_framing::FLAG_BR,
                    Some(local_bind_ip),
                    Some(&verify_p2p_ip),
                    verify_reply.p2p_port,
                    softbus_modem_framing::ROUTE_TYPE_WIFI_P2P,
                    softbus_modem_framing::FLAG_BR,
                    Some(local_bind_ip),
                    &mut bg,
                    ct,
                )
                .await?;
            let Some(dmodem) = dmodem else {
                try_send_br_p2p_disconnect(
                    &br_client,
                    derived_key,
                    auth_seq,
                    &wlan_adapter.mac,
                    &conn_tx_seq,
                )
                .await;
                return Ok(None);
            };

            {
                let seq = Arc::clone(&conn_tx_seq);
                let next_br_conn_seq = Some(Arc::new(move || {
                    seq.fetch_add(2, Ordering::SeqCst) + 2
                }) as Arc<dyn Fn() -> i64 + Send + Sync>);
                br_guard.disarm();
                Ok(Some(ActiveModemSession {
                    transport_mode: transport_label.to_string(),
                    local_p2p_ip: gc_info.local_ipv4.clone(),
                    local_p2p_mac: gc_info.local_mac.clone(),
                    p2p_interface_index: gc_info.interface_index,
                    p2p_interface_name: gc_info.interface_name.clone(),
                    peer_p2p_ip: go_offer.go_ip.clone(),
                    cell_info: dmodem.cell_info.clone(),
                    go_host: None,
                    gc_client: Some(crate::SendWrapper::new(gc_client)),
                    derived_key: derived_key.to_vec(),
                    auth_seq,
                    next_br_conn_seq,
                    inbound: Some(inbound),
                    br_client: Some(br_client),
                    lan_stream: None,
                    p2p_auth_stream: p2p_auth_write,
                    ch_manual: Some(dmodem.ch_manual),
                    ch_signal: Some(dmodem.ch_signal),
                    ch_user: Some(dmodem.ch_user),
                    bg_group: bg,
                    remote_callback: dmodem.remote_callback,
                    low_latency_guard: Mutex::new(None),
                }))
            }
        }
        .await;

        match result {
            Ok(session) => Ok(session),
            Err(err) if err.is_cancelled() && ct.is_cancelled() => Err(err),
            Err(err) => {
                self.trace(&format!(
                    "modem_connect_failed:{}:{}",
                    transport_label,
                    describe_error_for_trace(&err)
                ));
                Ok(None)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_complete_p2p_auth_handshake_async(
        &self,
        go_ip: &str,
        go_port: i32,
        local_gc_ip: &str,
        local_wlan_mac: &str,
        local_bt_mac: &str,
        trust: &ModemTrustState,
        local_device_name: &str,
        derived_key: &[u8],
        local_uuid: &str,
        local_network_id: &str,
        ct: &CancellationToken,
    ) -> Result<Option<(OwnedReadHalf, OwnedWriteHalf)>, ServiceEngineError> {
        let mut stage = "connect";
        let result: Result<Option<(OwnedReadHalf, OwnedWriteHalf)>, ServiceEngineError> = async {
            let local_ip: IpAddr = local_gc_ip.parse().map_err(|_| {
                ServiceEngineError::Argument("Local GC IP is invalid.".to_string())
            })?;
            let socket = TcpSocket::new_v4().map_err(ServiceEngineError::from)?;
            socket
                .bind(SocketAddr::new(local_ip, 0))
                .map_err(ServiceEngineError::from)?;
            let go_addr: SocketAddr = format!("{}:{}", go_ip, go_port)
                .parse()
                .map_err(|_| {
                    ServiceEngineError::Argument("GO endpoint is invalid.".to_string())
                })?;
            let stream = tokio::select! {
                result = tokio::time::timeout(Duration::from_secs(5), socket.connect(go_addr)) => {
                    match result {
                        Ok(res) => res.map_err(map_connect_io_error)?,
                        Err(_) => {
                            return Err(ServiceEngineError::Timeout(
                                "connect_timeout".to_string(),
                            ))
                        }
                    }
                }
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            };
            let _ = stream.set_nodelay(true);
            configure_modem_tcp_keepalive(&stream);
            let (mut read_half, mut write_half) = stream.into_split();
            let p2p_auth_seq = random_i32_range(1_000_000, 999_999_999) & !1;
            let p2p_conn_seq = AtomicI64::new(0);

            async fn send_p2p_auth_frame(
                writer: &mut OwnedWriteHalf,
                conn_seq: &AtomicI64,
                data_type: u32,
                auth_module: i32,
                auth_seq: i64,
                auth_flag: i32,
                body: &[u8],
                ct: &CancellationToken,
            ) -> Result<(), ServiceEngineError> {
                let c_seq = conn_seq.fetch_add(2, Ordering::SeqCst) + 2;
                let frame = softbus_modem_framing::pack_br_auth_frame(
                    c_seq,
                    data_type,
                    auth_module,
                    auth_seq,
                    auth_flag,
                    body,
                );
                send_raw_ct(writer, &frame, ct).await
            }

            stage = "dev_id";
            let dev_id_json = build_device_id_json(
                "retAuthInfo",
                local_uuid,
                &trust.local_udid,
                local_gc_ip,
                trust.local_user_id,
                trust.peer_access_user_sk_id,
                derived_key,
                &trust.local_account_id,
            )?;
            let mut body = dev_id_json.into_bytes();
            body.push(0);
            send_p2p_auth_frame(
                &mut write_half,
                &p2p_conn_seq,
                softbus_modem_framing::DATA_TYPE_DEVICE_ID,
                softbus_modem_framing::MODULE_TRUST_ENGINE,
                p2p_auth_seq as i64,
                0,
                &body,
                ct,
            )
            .await?;

            let dev_id_reply = read_next_auth_data_with_timeout_async(
                &mut read_half,
                softbus_modem_framing::DATA_TYPE_DEVICE_ID,
                Some(softbus_modem_framing::MODULE_TRUST_ENGINE),
                Duration::from_secs(5),
                ct,
            )
            .await?;
            let Some(dev_id_reply) = dev_id_reply else {
                self.trace("modem_gc_p2p_auth_hs_fail:dev_id_verify");
                return Ok(None);
            };
            if !verify_normalized_data_true(
                derived_key,
                &decode_null_trimmed_utf8(&dev_id_reply),
            ) {
                self.trace("modem_gc_p2p_auth_hs_fail:dev_id_verify");
                return Ok(None);
            }

            stage = "dev_info";
            let dev_info_json = build_device_info_json(
                5,
                local_device_name,
                &trust.local_udid,
                local_uuid,
                local_network_id,
                local_gc_ip,
                &trust.local_account_id,
                trust.local_user_id,
                local_bt_mac,
                local_wlan_mac,
                &unknown_mac_address(),
            );
            let mut dev_info_bytes = dev_info_json.into_bytes();
            dev_info_bytes.push(0);
            let enc_dev_info = SoftBusModemCrypto::encrypt_with_key_index(
                derived_key,
                p2p_auth_seq,
                &dev_info_bytes,
            )
            .map_err(map_modem_error)?;
            send_p2p_auth_frame(
                &mut write_half,
                &p2p_conn_seq,
                softbus_modem_framing::DATA_TYPE_DEVICE_INFO,
                softbus_modem_framing::MODULE_AUTH_CONNECTION,
                p2p_auth_seq as i64,
                0,
                &enc_dev_info,
                ct,
            )
            .await?;
            let dev_info_reply = read_next_auth_data_with_timeout_async(
                &mut read_half,
                softbus_modem_framing::DATA_TYPE_DEVICE_INFO,
                Some(softbus_modem_framing::MODULE_AUTH_CONNECTION),
                Duration::from_secs(5),
                ct,
            )
            .await?;
            if dev_info_reply.is_none() {
                self.trace("modem_gc_p2p_auth_hs_fail:dev_info_timeout");
                return Ok(None);
            }

            stage = "close_ack";
            send_p2p_auth_frame(
                &mut write_half,
                &p2p_conn_seq,
                softbus_modem_framing::DATA_TYPE_CLOSE_ACK,
                0,
                p2p_auth_seq as i64,
                0,
                &[0x00],
                ct,
            )
            .await?;
            let _ = read_next_auth_data_with_timeout_async(
                &mut read_half,
                softbus_modem_framing::DATA_TYPE_CLOSE_ACK,
                None,
                Duration::from_millis(1500),
                ct,
            )
            .await?;

            stage = "ctrl_hs";
            let hs_json = softbus_modem_framing::build_p2p_ctrl_chl_handshake_json(
                local_wlan_mac,
                local_gc_ip,
            );
            let enc_hs = SoftBusModemCrypto::encrypt_with_key_index(
                derived_key,
                p2p_auth_seq,
                hs_json.as_bytes(),
            )
            .map_err(map_modem_error)?;
            send_p2p_auth_frame(
                &mut write_half,
                &p2p_conn_seq,
                softbus_modem_framing::DATA_TYPE_CONNECTION,
                softbus_modem_framing::MODULE_P2P_LINK,
                1,
                0,
                &enc_hs,
                ct,
            )
            .await?;

            self.trace("modem_gc_p2p_auth_hs_ok");
            Ok(Some((read_half, write_half)))
        }
        .await;

        match result {
            Ok(value) => Ok(value),
            Err(err) if err.is_cancelled() && ct.is_cancelled() => Err(err),
            Err(err) => {
                self.trace(&format!(
                    "modem_gc_p2p_auth_hs_fail:{}:{}",
                    stage,
                    describe_connect_error_for_trace(&err)
                ));
                Ok(None)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_dmodem_handshake_async(
        &self,
        derived_key: &[u8],
        auth_seq: i32,
        local_uuid: &str,
        local_p2p_ip: &str,
        signal_ip: &str,
        signal_port: i32,
        signal_route_type: i32,
        signal_open_flags: u32,
        signal_bind: Option<IpAddr>,
        user_ip: Option<&str>,
        user_port: i32,
        user_route_type: i32,
        user_open_flags: u32,
        user_bind: Option<IpAddr>,
        bg: &mut BgGroup,
        ct: &CancellationToken,
    ) -> Result<Option<DModemHandshakeResult>, ServiceEngineError> {
        let manual_hs: WaitCell<Vec<u8>> = WaitCell::new();
        let cap_neg: WaitCell<Vec<u8>> = WaitCell::new();
        let ril_hs: WaitCell<Vec<u8>> = WaitCell::new();
        let got_14016: WaitCell<bool> = WaitCell::new();
        let got_14026: WaitCell<bool> = WaitCell::new();
        let route_ack: WaitCell<(i32, i32)> = WaitCell::new();
        let signal_rx_trace_count = Arc::new(AtomicI32::new(0));
        let captured_cell_info: Arc<Mutex<Option<ModemCellularNetInfo>>> =
            Arc::new(Mutex::new(None));
        let handshake_completed = Arc::new(AtomicI32::new(0));
        let remote_callback = RemoteCallbackSlot::new();
        let trace = self.inner.trace.clone();

        let start_tdc_reader = |ch: Arc<TdcChannel>, channel_name: &'static str, is_signal: bool, is_manual: bool, bg: &mut BgGroup| {
            let manual_hs = manual_hs.clone();
            let cap_neg = cap_neg.clone();
            let ril_hs = ril_hs.clone();
            let got_14016 = got_14016.clone();
            let got_14026 = got_14026.clone();
            let route_ack = route_ack.clone();
            let signal_rx_trace_count = Arc::clone(&signal_rx_trace_count);
            let captured_cell_info = Arc::clone(&captured_cell_info);
            let handshake_completed = Arc::clone(&handshake_completed);
            let remote_callback = remote_callback.clone();
            let bg_cancel = bg.token();
            let trace = trace.clone();
            bg.push(tokio::spawn(async move {
                let post_rx_count = AtomicI32::new(0);
                while ch.is_open() && !bg_cancel.is_cancelled() {
                    let data = ch.read_bytes_async(&bg_cancel).await;
                    let Some(data) = data else {
                        if !bg_cancel.is_cancelled() {
                            let reason = ch
                                .last_read_close_reason()
                                .unwrap_or_else(|| "unknown".to_string());
                            if let Some(t) = &trace {
                                let _ = std::panic::catch_unwind(
                                    std::panic::AssertUnwindSafe(|| {
                                        t(&format!(
                                            "modem_tdc_closed:{}:{}",
                                            channel_name, reason
                                        ));
                                    }),
                                );
                                if is_signal {
                                    let _ = std::panic::catch_unwind(
                                        std::panic::AssertUnwindSafe(|| {
                                            t(&format!(
                                                "modem_remote_stop:signal_closed:{}",
                                                reason
                                            ));
                                        }),
                                    );
                                }
                            }
                            if is_signal {
                                remote_callback.invoke();
                            }
                        }
                        break;
                    };

                    if handshake_completed.load(Ordering::SeqCst) != 0
                        && post_rx_count.fetch_add(1, Ordering::SeqCst) < 50
                    {
                        let receiver = if data.len() >= 16 {
                            i32::from_le_bytes(data[12..16].try_into().unwrap())
                        } else {
                            -1
                        };
                        let rx_unsol = if data.len() >= 24 {
                            u16::from_le_bytes(data[22..24].try_into().unwrap())
                        } else {
                            0
                        };
                        if let Some(t) = &trace {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                t(&format!(
                                    "modem_tdc_rx:{}:len={},r={},u={}",
                                    channel_name,
                                    data.len(),
                                    receiver,
                                    rx_unsol
                                ));
                            }));
                        }
                    }

                    if is_manual && !data.is_empty() {
                        let _ = manual_hs.try_set(data.clone());
                    }

                    if is_signal
                        && !ril_hs.is_completed()
                        && signal_rx_trace_count.fetch_add(1, Ordering::SeqCst) < 10
                    {
                        let receiver = if data.len() >= 16 {
                            i32::from_le_bytes(data[12..16].try_into().unwrap())
                        } else {
                            -1
                        };
                        let unsol_id = if data.len() >= 24 {
                            u16::from_le_bytes(data[22..24].try_into().unwrap())
                        } else {
                            0
                        };
                        if let Some(t) = &trace {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                t(&format!(
                                    "modem_sig_rx:len={},r={},u={}",
                                    data.len(),
                                    receiver,
                                    unsol_id
                                ));
                            }));
                        }
                    }

                    if is_signal && dmodem_protocol::is_capability_negotiate_request(&data) {
                        let _ = cap_neg.try_set(data.clone());
                    }
                    if is_signal && dmodem_protocol::is_ril_handshake_request(&data) {
                        let _ = ril_hs.try_set(data.clone());
                    }
                    if dmodem_protocol::is_logical_ready(&data) {
                        let _ = got_14016.try_set(true);
                    }
                    if let Some(net_info) = dmodem_protocol::try_parse_cellular_net_info(&data) {
                        *captured_cell_info
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) = Some(net_info);
                    }
                    if let Some((op, rsp)) =
                        dmodem_protocol::try_parse_cellular_data_response(&data)
                    {
                        if op == 1 && rsp == 0 {
                            let _ = got_14026.try_set(true);
                        }
                    }
                    if let Some(ack) = dmodem_protocol::try_parse_route_ack(&data) {
                        let _ = route_ack.try_set(ack);
                    }
                    if data.len() >= 24
                        && u16::from_le_bytes(data[22..24].try_into().unwrap())
                            == dmodem_protocol::UNSOL_ID_MODEM_STOPPED
                    {
                        let receiver =
                            i32::from_le_bytes(data[12..16].try_into().unwrap());
                        if let Some(t) = &trace {
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                t(&format!(
                                    "modem_remote_stop:unsol_14004:ch={},r={},len={}",
                                    channel_name,
                                    receiver,
                                    data.len()
                                ));
                            }));
                        }
                        remote_callback.invoke();
                    }
                }
            }));
        };

        let ch_manual = TdcChannel::open_async(
            derived_key,
            auth_seq,
            local_uuid,
            "com.huawei.boosterd.manualhandshake",
            "manual",
            signal_ip,
            signal_port,
            signal_route_type,
            signal_open_flags,
            signal_bind,
            trace.clone(),
            ct,
        )
        .await;
        let Some(ch_manual) = ch_manual else {
            self.trace("modem_stage_fail:tdc_manual");
            return Ok(None);
        };
        start_tdc_reader(Arc::clone(&ch_manual), "manual", false, true, bg);

        let manual_reply =
            wait_with_timeout(&manual_hs, Duration::from_secs(4), ct).await?;
        if let Some(manual_reply) = manual_reply {
            let hs_res = if manual_reply.len() >= 26 {
                i16::from_le_bytes(manual_reply[24..26].try_into().unwrap())
            } else {
                -1
            };
            self.trace(&format!(
                "modem_manual_hs:len={},res={}",
                manual_reply.len(),
                hs_res
            ));
            delay_ct(Duration::from_millis(120), ct).await?;
        } else {
            self.trace("modem_manual_hs:timeout");
        }

        let ch_signal = TdcChannel::open_async(
            derived_key,
            auth_seq,
            local_uuid,
            "com.huawei.boosterd.signal",
            "signal",
            signal_ip,
            signal_port,
            signal_route_type,
            signal_open_flags,
            signal_bind,
            trace.clone(),
            ct,
        )
        .await;
        let Some(ch_signal) = ch_signal else {
            self.trace("modem_stage_fail:tdc_signal");
            return Ok(None);
        };
        start_tdc_reader(Arc::clone(&ch_signal), "signal", true, false, bg);

        if wait_with_timeout(&cap_neg, Duration::from_secs(6), ct)
            .await?
            .is_none()
        {
            self.trace("modem_stage_fail:cap_neg_timeout");
            return Ok(None);
        }
        ch_signal
            .send_bytes_async(&dmodem_protocol::build_capability_negotiate_response(), ct)
            .await?;

        let Some(ril_req) =
            wait_with_timeout(&ril_hs, Duration::from_secs(5), ct).await?
        else {
            self.trace("modem_stage_fail:ril_hs_timeout");
            return Ok(None);
        };
        let ril_reply = dmodem_protocol::build_ril_handshake_reply(&ril_req)
            .map_err(map_modem_error)?;
        ch_signal.send_bytes_async(&ril_reply, ct).await?;

        match wait_with_timeout(&got_14016, Duration::from_secs(5), ct).await? {
            Some(true) => {}
            _ => {
                self.trace("modem_stage_fail:wait_14016_timeout");
                return Ok(None);
            }
        }
        delay_ct(Duration::from_millis(400), ct).await?;

        let mut ch_user: Option<Arc<TdcChannel>> = None;
        if let Some(user_ip) = user_ip.filter(|ip| !ip.trim().is_empty()) {
            if user_port > 0 {
                ch_user = TdcChannel::open_async(
                    derived_key,
                    auth_seq,
                    local_uuid,
                    "com.huawei.boosterd.user",
                    "user",
                    user_ip,
                    user_port,
                    user_route_type,
                    user_open_flags,
                    user_bind,
                    trace.clone(),
                    ct,
                )
                .await;
            }
        }
        let Some(ch_user) = ch_user else {
            self.trace("modem_stage_fail:tdc_user");
            return Ok(None);
        };
        start_tdc_reader(Arc::clone(&ch_user), "user", false, false, bg);
        delay_ct(Duration::from_millis(700), ct).await?;

        ch_signal
            .send_bytes_async(&dmodem_protocol::build_cellular_data_request(true), ct)
            .await?;
        let _ = wait_with_timeout(&got_14026, Duration::from_secs(4), ct).await;

        let msg5502 = dmodem_protocol::build_route_config_request(&ril_req, local_p2p_ip)
            .map_err(map_modem_error)?;
        ch_user.send_bytes_async(&msg5502, ct).await?;

        let route_ack_value =
            wait_with_timeout(&route_ack, Duration::from_secs(6), ct).await?;
        match route_ack_value {
            Some((_, result)) if result == 0 => {}
            Some((_, result)) => {
                self.trace(&format!("modem_stage_fail:route_ack:res={}", result));
                return Ok(None);
            }
            None => {
                self.trace("modem_stage_fail:route_ack:timeout");
                return Ok(None);
            }
        }

        handshake_completed.store(1, Ordering::SeqCst);
        let cell_info = captured_cell_info
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let result = DModemHandshakeResult {
            ch_manual,
            ch_signal,
            ch_user,
            cell_info,
            remote_callback,
        };
        Ok(Some(result))
    }

    async fn tear_down_session_async(&self, mut session: ActiveModemSession, send_deactivate: bool) {
        session.remote_callback.set(None);

        if send_deactivate {
            if let Some(ch_signal) = &session.ch_signal {
                if ch_signal.is_open() {
                    let temp_ct = CancellationToken::new();
                    let off = dmodem_protocol::build_cellular_data_request(false);
                    let send_future = ch_signal.send_bytes_async(&off, &temp_ct);
                    let _ = tokio::time::timeout(Duration::from_millis(800), send_future).await;
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
            }
        }

        if session.gc_client.is_some() {
            if let (Some(br), Some(next_seq)) = (&session.br_client, &session.next_br_conn_seq) {
                if br.is_connected() {
                    let disc_json = softbus_modem_framing::build_p2p_disconnect_v1_request_json(
                        &session.local_p2p_mac,
                    );
                    if let Ok(enc_disc) = SoftBusModemCrypto::encrypt_with_key_index(
                        &session.derived_key,
                        session.auth_seq,
                        disc_json.as_bytes(),
                    ) {
                        let frame = softbus_modem_framing::pack_br_auth_frame(
                            next_seq(),
                            softbus_modem_framing::DATA_TYPE_CONNECTION,
                            softbus_modem_framing::MODULE_P2P_LINK,
                            9,
                            0,
                            &enc_disc,
                        );
                        let _ = br.send_all(&frame);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    let force_json =
                        softbus_modem_framing::build_p2p_force_disconnect_v1_request_json(
                            &session.local_p2p_mac,
                        );
                    if let Ok(enc_force) = SoftBusModemCrypto::encrypt_with_key_index(
                        &session.derived_key,
                        session.auth_seq,
                        force_json.as_bytes(),
                    ) {
                        let frame = softbus_modem_framing::pack_br_auth_frame(
                            next_seq(),
                            softbus_modem_framing::DATA_TYPE_CONNECTION,
                            softbus_modem_framing::MODULE_P2P_LINK,
                            10,
                            0,
                            &enc_force,
                        );
                        let _ = br.send_all(&frame);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }

        session.release_low_latency_guard();
        session.bg_group.cancel.cancel();
        if let Some(ch) = &session.ch_user {
            ch.dispose_async().await;
        }
        if let Some(ch) = &session.ch_signal {
            ch.dispose_async().await;
        }
        if let Some(ch) = &session.ch_manual {
            ch.dispose_async().await;
        }
        if let Some(br) = &session.br_client {
            br.dispose();
        }
        for handle in session.bg_group.tasks.drain(..) {
            handle.abort();
        }
        // Drop owned resources explicitly in the same order as the reference.
        let _ = session.p2p_auth_stream.take();
        let _ = session.lan_stream.take();
        let _ = session.inbound.take();
        let _ = session.ch_user.take();
        let _ = session.ch_signal.take();
        let _ = session.ch_manual.take();
        let _ = session.br_client.take();
        let _ = session.go_host.take();
        let _ = session.gc_client.take();
    }

    // ---- Post-bind LAN LNN metadata capture ------------------------------

    async fn populate_peer_metadata_over_lan_async(
        &self,
        trust: &mut ModemTrustState,
        ct: &CancellationToken,
    ) {
        if !trust.is_complete_for_lan_connect() {
            return;
        }
        let result: Result<(), ServiceEngineError> = async {
            let pin_session_key = decode_hex(&trust.pin_session_key_hex)?;
            let derived_key = DmHash::derive_normalized_lnn_key(
                &pin_session_key,
                &trust.local_lnn_cred_id,
                &trust.peer_lnn_cred_id,
            )
            .map_err(map_modem_error)?;
            let local_uuid =
                compute_sha256_lower_hex(&format!("fenxiang-uuid-{}", trust.local_udid));
            let local_network_id =
                compute_sha256_lower_hex(&format!("fenxiang-netid-{}", trust.local_udid));
            let auth_seq = random_i32_range(1_000_000, 999_999_999) & !1;

            let stream = tokio::select! {
                result = tokio::time::timeout(
                    Duration::from_secs(5),
                    TcpStream::connect((
                        trust.peer_last_lan_ip.as_str(),
                        trust.peer_last_lan_port as u16,
                    )),
                ) => match result {
                    Ok(res) => res?,
                    Err(_) => return Err(ServiceEngineError::Cancelled),
                },
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            };
            let local_addr = stream.local_addr()?.ip();
            let local_addr = match local_addr {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                other => other,
            };
            let (mut read_half, mut write_half) = stream.into_split();

            let dev_id_json = build_device_id_json(
                "getAuthInfo",
                &local_uuid,
                &trust.local_udid,
                &local_addr.to_string(),
                trust.local_user_id,
                trust.peer_access_user_sk_id,
                &derived_key,
                &trust.local_account_id,
            )?;
            let mut body = dev_id_json.into_bytes();
            body.push(0);
            send_conn_frame_writer(
                &mut write_half,
                softbus_modem_framing::MODULE_TRUST_ENGINE,
                auth_seq as i64,
                0,
                &body,
                ct,
            )
            .await?;

            let dev_id_reply = read_conn_frame_timed(
                &mut read_half,
                Some(Duration::from_secs(5)),
                ct,
            )
            .await;
            let Some(dev_id_reply) = dev_id_reply else {
                return Ok(());
            };
            if dev_id_reply.module != softbus_modem_framing::MODULE_TRUST_ENGINE {
                return Ok(());
            }
            if !verify_normalized_data_true(
                &derived_key,
                &decode_null_trimmed_utf8(&dev_id_reply.payload),
            ) {
                return Ok(());
            }

            let dev_info_json = build_device_info_json(
                1,
                &trust.local_device_name,
                &trust.local_udid,
                &local_uuid,
                &local_network_id,
                &local_addr.to_string(),
                &trust.local_account_id,
                trust.local_user_id,
                &unknown_mac_address(),
                &unknown_mac_address(),
                &unknown_mac_address(),
            );
            let mut dev_info_bytes = dev_info_json.into_bytes();
            dev_info_bytes.push(0);
            let enc = SoftBusModemCrypto::encrypt_with_key_index(
                &derived_key,
                auth_seq,
                &dev_info_bytes,
            )
            .map_err(map_modem_error)?;
            send_conn_frame_writer(
                &mut write_half,
                softbus_modem_framing::MODULE_AUTH_CONNECTION,
                auth_seq as i64,
                0,
                &enc,
                ct,
            )
            .await?;

            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let frame =
                    read_conn_frame_timed(&mut read_half, Some(remaining), ct).await;
                let Some(frame) = frame else {
                    break;
                };
                if frame.module != softbus_modem_framing::MODULE_AUTH_CONNECTION {
                    continue;
                }
                if let Ok((plain, _)) =
                    SoftBusModemCrypto::decrypt_with_key_index(&derived_key, &frame.payload)
                {
                    let peer_json = decode_null_trimmed_utf8(&plain);
                    let bt_mac = try_get_json_string(&peer_json, "BT_MAC")
                        .or_else(|| try_get_json_string(&peer_json, "BR_MAC_ADDR"));
                    if let Some(bt_mac) = bt_mac {
                        if ModemTrustState::try_parse_mac48(Some(&bt_mac)).is_some() {
                            trust.peer_bt_mac = bt_mac;
                        }
                    }
                    if let Some(p2p_mac) = try_get_json_string(&peer_json, "P2P_MAC_ADDR") {
                        if ModemTrustState::try_parse_mac48(Some(&p2p_mac)).is_some() {
                            trust.peer_p2p_mac = p2p_mac;
                        }
                    }
                    if let Some(dev_name) = try_get_json_string(&peer_json, "DEVICE_NAME") {
                        if !dev_name.trim().is_empty() {
                            trust.peer_device_name = dev_name;
                        }
                    }
                    if let Some(net_id) = try_get_json_string(&peer_json, "NETWORK_ID") {
                        if !net_id.trim().is_empty() {
                            trust.peer_network_id = net_id;
                        }
                    }
                    break;
                }
            }
            Ok(())
        }
        .await;
        if let Err(err) = result {
            self.trace(&format!(
                "modem_meta_capture_skipped:{}",
                err.type_name()
            ));
        }
    }

    async fn try_discover_peer_lan_ip_async(
        &self,
        local_device_name: &str,
        timeout: Duration,
        ct: &CancellationToken,
    ) -> Result<Option<String>, ServiceEngineError> {
        let random_hex = hex_lower(&random_bytes(16));
        let local_id = format!("modem-{}", &random_hex[..12]);
        let device_name = if local_device_name.trim().is_empty() {
            machine_name()
        } else {
            local_device_name.trim().to_string()
        };
        let discovery = match LanCoapDiscoveryService::new(local_id, device_name, 5684) {
            Ok(service) => Arc::new(service),
            Err(_) => return Ok(None),
        };
        let cell: WaitCell<String> = WaitCell::new();
        {
            let d2 = Arc::clone(&discovery);
            let cell = cell.clone();
            discovery.set_peers_changed_handler(move || {
                if let Some(peer) = d2
                    .get_peers_snapshot()
                    .into_iter()
                    .find(|p| !p.wlan_ip.trim().is_empty())
                {
                    let _ = cell.try_set(peer.wlan_ip);
                }
            });
        }
        let result: Result<Option<String>, ServiceEngineError> = async {
            discovery
                .start()
                .await
                .map_err(|e| ServiceEngineError::Io(e.to_string()))?;
            let value = wait_with_timeout(&cell, timeout, ct).await?;
            Ok(value)
        }
        .await;
        discovery.stop();
        match result {
            Ok(value) => Ok(value),
            Err(err) if err.is_cancelled() => Err(err),
            Err(_) => Ok(None),
        }
    }

    pub fn dispose(&self) {
        if self.inner.disposed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.dispose_bind_session();
        let session = self
            .inner
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        self.inner.route_manager.rollback();
        if let Some(session) = session {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let engine = Arc::downgrade(&self.inner);
                handle.spawn(async move {
                    if let Some(inner) = engine.upgrade() {
                        let wrapper = ModemShareEngine { inner };
                        wrapper.tear_down_session_async(session, true).await;
                    } else {
                        drop(session);
                    }
                });
            } else {
                drop(session);
            }
        }
    }
}

// ---- Standalone helpers ---------------------------------------------------

fn build_device_id_json(
    te_cmd: &str,
    local_uuid: &str,
    local_udid: &str,
    local_ip: &str,
    local_user_id: i32,
    peer_access_user_sk_id: i32,
    derived_key: &[u8],
    local_account_id: &str,
) -> Result<String, ServiceEngineError> {
    let dev_ip_hash = hex_upper(&Sha256::digest(local_ip.as_bytes()));
    let normalized = SoftBusModemCrypto::encrypt_raw_aes_gcm(derived_key, b"true")
        .map_err(map_modem_error)?;
    let normalized_data_hex = hex_upper(&normalized);
    Ok(j_obj(vec![
        ("TECmd", J::S(te_cmd.to_string())),
        ("TEData", J::S(local_uuid.to_string())),
        ("TEDeviceId", J::S(local_udid.to_string())),
        ("DataBufSize", J::I(65536)),
        ("softbusVersion", J::I(2)),
        ("authVersion", J::I(3)),
        ("exchangeIdType", J::I(0)),
        ("AuthModule", J::I(0)),
        ("AUTH_START_STATE", J::I(5)),
        ("DevIpHash", J::S(dev_ip_hash)),
        ("isNormalized", J::B(true)),
        ("dmLocalDeviceKeyId", J::I(LOCAL_ACCESS_USER_SK_ID as i64)),
        ("dmRemoteDeviceKeyId", J::I(peer_access_user_sk_id as i64)),
        ("normalizedData", J::S(normalized_data_hex)),
        ("supportInfoCompress", J::S("false".to_string())),
        ("USERID", J::I(local_user_id as i64)),
        ("PEER_USERID", J::I(100)),
        ("UDID_SHORT_HASH", J::S(DmHash::get_udid_hash(local_udid))),
        (
            "accountHash",
            J::S(compute_sha256_lower_hex(local_account_id)),
        ),
    ]))
}

#[allow(clippy::too_many_arguments)]
fn build_device_info_json(
    code: i32,
    local_device_name: &str,
    local_udid: &str,
    local_uuid: &str,
    local_network_id: &str,
    local_ip: &str,
    local_account_id: &str,
    local_user_id: i32,
    bt_mac: &str,
    p2p_mac: &str,
    hml_mac: &str,
) -> String {
    j_obj(vec![
        ("CODE", J::I(code as i64)),
        ("BUS_MAX_VERSION", J::I(2)),
        ("BUS_MIN_VERSION", J::I(1)),
        ("AUTH_PORT", J::I(LOCAL_AUTH_PORT as i64)),
        ("SESSION_PORT", J::I(LOCAL_SESSION_PORT as i64)),
        ("PROXY_PORT", J::I(LOCAL_PROXY_PORT as i64)),
        ("DEV_IP", J::S(local_ip.to_string())),
        ("OFFLINE_CODE", J::S(base64_encode(&[0u8; 4]))),
        ("DEVICE_NAME", J::S(local_device_name.to_string())),
        ("UNIFIED_DEVICE_NAME", J::S(local_device_name.to_string())),
        ("DEVICE_TYPE", J::S("PAD".to_string())),
        ("DEVICE_UDID", J::S(local_udid.to_string())),
        ("UUID", J::S(local_uuid.to_string())),
        ("DEVICE_UUID", J::S(local_uuid.to_string())),
        ("NETWORK_ID", J::S(local_network_id.to_string())),
        ("NODE_ADDR", J::S("127.0.0.1".to_string())),
        ("VERSION_TYPE", J::S("LITE".to_string())),
        ("SW_VERSION", J::S("5.1.0".to_string())),
        ("MASTER_UDID", J::S(local_udid.to_string())),
        ("MASTER_WEIGHT", J::I(50)),
        ("CONN_CAP", J::I(303)),
        ("NEW_CONN_CAP", J::I(303)),
        ("STATIC_NET_CAP", J::I(255)),
        ("AUTH_CAP", J::I(0)),
        ("TRANSPORT_PROTOCOL", J::I(1)),
        ("OS_TYPE", J::I(10)),
        ("OS_VERSION", J::S("5.1.0".to_string())),
        ("DEVICE_SECURITY_LEVEL", J::I(4)),
        ("REMAIN_POWER", J::I(100)),
        ("IS_CHARGING", J::B(true)),
        ("IS_SCREENON", J::B(true)),
        ("P2P_ROLE", J::I(0)),
        ("ACCOUNT_ID", J::I(0)),
        ("ACCOUNT_UID", J::S(local_account_id.to_string())),
        ("USERID", J::I(local_user_id as i64)),
        ("BR_MAC_ADDR", J::S(bt_mac.to_string())),
        ("BT_MAC", J::S(bt_mac.to_string())),
        ("P2P_MAC_ADDR", J::S(p2p_mac.to_string())),
        ("HML_MAC", J::S(hml_mac.to_string())),
        ("WIFI_VERSION", J::I(0)),
        ("BLE_VERSION", J::I(0)),
        ("NODE_DATA_CHANGE_FLAG", J::I(1)),
        ("WIFI_BUFF_SIZE", J::I(65536)),
    ])
}

fn verify_normalized_data_true(derived_key: &[u8], reply_json: &str) -> bool {
    let Some(nd_hex) = try_get_json_string(reply_json, "normalizedData") else {
        return false;
    };
    if nd_hex.trim().is_empty() {
        return false;
    }
    let Ok(raw) = decode_hex(&nd_hex) else {
        return false;
    };
    match SoftBusModemCrypto::decrypt_raw_aes_gcm(derived_key, &raw) {
        Ok(plain) => String::from_utf8_lossy(&plain) == "true",
        Err(_) => false,
    }
}

fn handle_p2p_link_reply(derived_key: &[u8], body: &[u8], cell: &WaitCell<String>) {
    let Ok((plain, _)) = SoftBusModemCrypto::decrypt_with_key_index(derived_key, body) else {
        return;
    };
    let text = decode_null_trimmed_utf8(&plain);
    let res = try_get_json_int32(&text, "KEY_RESULT").unwrap_or(-1);
    if res == 0 {
        if let Some(ip) = try_get_json_string(&text, "KEY_IP") {
            if !ip.trim().is_empty() {
                let _ = cell.try_set(ip.trim().to_string());
            }
        }
    }
}

fn handle_p2p_go_offer_reply(derived_key: &[u8], body: &[u8], cell: &WaitCell<P2pGoOffer>) {
    let Ok((plain, _)) = SoftBusModemCrypto::decrypt_with_key_index(derived_key, body) else {
        return;
    };
    let text = decode_null_trimmed_utf8(&plain);
    if let Some(offer) = softbus_modem_framing::try_parse_p2p_go_offer(&text) {
        let _ = cell.try_set(offer);
    }
}

fn handle_verify_p2p_reply(derived_key: &[u8], body: &[u8], cell: &WaitCell<VerifyP2pReply>) {
    let Ok((plain, _)) = SoftBusModemCrypto::decrypt_with_key_index(derived_key, body) else {
        return;
    };
    let text = decode_null_trimmed_utf8(&plain);
    let _ = cell.try_set(VerifyP2pReply {
        p2p_ip: try_get_json_string(&text, "P2P_IP"),
        p2p_port: try_get_json_int32(&text, "P2P_PORT").unwrap_or(0),
        err_code: try_get_json_int32(&text, "ERR_CODE").unwrap_or(0),
    });
}

async fn read_next_auth_data_with_timeout_async(
    reader: &mut OwnedReadHalf,
    expected_data_type: u32,
    expected_module: Option<i32>,
    timeout: Duration,
    ct: &CancellationToken,
) -> Result<Option<Vec<u8>>, ServiceEngineError> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let frame = read_conn_frame_timed(reader, Some(remaining), ct).await;
        let Some(frame) = frame else {
            if ct.is_cancelled() {
                return Err(ServiceEngineError::Cancelled);
            }
            return Ok(None);
        };
        if frame.module != softbus_modem_framing::MODULE_DEVICE_AUTH {
            continue;
        }
        let Some((auth, body)) =
            softbus_modem_framing::try_unpack_auth_data(&frame.payload)
        else {
            continue;
        };
        if auth.data_type != expected_data_type {
            continue;
        }
        if let Some(module) = expected_module {
            if auth.module != module {
                continue;
            }
        }
        return Ok(Some(body.to_vec()));
    }
    Ok(None)
}

async fn try_send_br_p2p_disconnect(
    br_client: &BluetoothRfcommClient,
    derived_key: &[u8],
    auth_seq: i32,
    local_mac: &str,
    conn_tx_seq: &AtomicI64,
) {
    let disc_json = softbus_modem_framing::build_p2p_disconnect_v1_request_json(local_mac);
    if let Ok(enc_disc) = SoftBusModemCrypto::encrypt_with_key_index(
        derived_key,
        auth_seq,
        disc_json.as_bytes(),
    ) {
        let frame = softbus_modem_framing::pack_br_auth_frame(
            conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
            softbus_modem_framing::DATA_TYPE_CONNECTION,
            softbus_modem_framing::MODULE_P2P_LINK,
            9,
            0,
            &enc_disc,
        );
        let _ = br_client.send_all(&frame);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let force_json =
        softbus_modem_framing::build_p2p_force_disconnect_v1_request_json(local_mac);
    if let Ok(enc_force) = SoftBusModemCrypto::encrypt_with_key_index(
        derived_key,
        auth_seq,
        force_json.as_bytes(),
    ) {
        let frame = softbus_modem_framing::pack_br_auth_frame(
            conn_tx_seq.fetch_add(2, Ordering::SeqCst) + 2,
            softbus_modem_framing::DATA_TYPE_CONNECTION,
            softbus_modem_framing::MODULE_P2P_LINK,
            10,
            0,
            &enc_force,
        );
        let _ = br_client.send_all(&frame);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

/// Formats a traffic notification body with redacted byte totals.
pub fn format_traffic_notification(rx_bytes: i64, tx_bytes: i64) -> String {
    let rx = rx_bytes.max(0);
    let tx = tx_bytes.max(0);
    let total = rx.saturating_add(tx);
    format!(
        "本次使用流量 {}，下行 {}，上行 {}",
        dmodem_protocol::format_traffic_bytes(total),
        dmodem_protocol::format_traffic_bytes(rx),
        dmodem_protocol::format_traffic_bytes(tx)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let mut bytes = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut bytes);
            let name = format!(
                "fenxiang-modem-test-{}-{}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::SeqCst),
                hex_lower(&bytes)
            );
            let path = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn combine(&self, part: &str) -> String {
            self.path.join(part).to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn snapshot_defaults_and_serialization_match_ipc_schema() {
        let temp = TempDir::new();
        let trace_tags = Arc::new(Mutex::new(Vec::<String>::new()));
        let trace_clone = Arc::clone(&trace_tags);
        let engine = ModemShareEngine::new(
            &temp.combine("modem_trust.json"),
            Some(Arc::new(move |tag: &str| {
                trace_clone.lock().unwrap().push(tag.to_string());
            })),
        )
        .unwrap();
        assert_eq!(engine.trust_file_path().file_name().unwrap(), "modem_trust.json");
        let snapshot = engine.get_snapshot();
        assert_eq!(snapshot.state, "idle");
        assert!(!snapshot.bound);
        assert!(!snapshot.ready_for_bluetooth);
        assert_eq!(snapshot.message, "未连接");

        let json = serde_json::to_string(&snapshot).unwrap();
        let decoded: ModemStatusSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, snapshot);
        assert!(json.contains("\"state\":\"idle\""));
        assert!(!json.to_lowercase().contains("pin_session_key"));
    }

    #[test]
    fn snapshot_serialization_redacts_trust_secrets() {
        let temp = TempDir::new();
        let store =
            ModemTrustStore::new(&temp.combine("modem_trust.json")).unwrap();
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        let key_hex = hex_lower(&key);
        let synthetic_bt_mac = ["02", "11", "22", "33", "44", "55"].join(":");
        let mut trust = ModemTrustState {
            local_udid: ModemTrustStore::generate_local_udid(),
            peer_device_name: "Mate 80".to_string(),
            peer_bt_mac: synthetic_bt_mac.clone(),
            peer_lnn_cred_id: "peer-cred-id".to_string(),
            peer_access_user_sk_id: 1996915956,
            pin_session_key_hex: key_hex.clone(),
            lnn_psk_hex: hex_lower(&key),
            tx_psk_hex: hex_lower(&key),
            ..Default::default()
        };
        store.save(&mut trust).unwrap();
        let engine =
            ModemShareEngine::new(&temp.combine("modem_trust.json"), None).unwrap();
        let snapshot = engine.get_snapshot();
        assert!(snapshot.bound);
        assert!(snapshot.ready_for_bluetooth);
        assert_eq!(snapshot.peer_device_name, "Mate 80");
        let json = serde_json::to_string(&snapshot).unwrap();
        assert!(!json.contains(&key_hex));
        assert!(!json.contains(&synthetic_bt_mac));
    }

    #[test]
    fn connect_without_trust_sets_error_state_without_touching_radios() {
        let temp = TempDir::new();
        let engine =
            ModemShareEngine::new(&temp.combine("modem_trust.json"), None).unwrap();
        let rt = runtime();
        rt.block_on(async {
            let ct = CancellationToken::new();
            let snapshot = engine
                .connect_async("TestPC", true, &ct)
                .await
                .unwrap();
            assert_eq!(snapshot.state, "error");
            assert_eq!(snapshot.message, "尚未绑定手机，请先完成一次性连接码绑定。");
        });
    }

    #[test]
    fn submit_pin_rejects_too_short_or_non_digit_pin() {
        let temp = TempDir::new();
        let engine =
            ModemShareEngine::new(&temp.combine("modem_trust.json"), None).unwrap();
        let rt = runtime();
        rt.block_on(async {
            let ct = CancellationToken::new();
            let snapshot = engine.submit_pin_async("12345", &ct).await.unwrap();
            assert_eq!(snapshot.state, "awaiting_pin");
            assert_eq!(snapshot.message, "请输入有效的 6 位数字连接码。");
            let snapshot = engine.submit_pin_async("12ab56", &ct).await.unwrap();
            assert_eq!(snapshot.state, "awaiting_pin");
        });
    }

    #[test]
    fn start_pin_bind_rejects_invalid_ipv4() {
        let temp = TempDir::new();
        let engine =
            ModemShareEngine::new(&temp.combine("modem_trust.json"), None).unwrap();
        let rt = runtime();
        rt.block_on(async {
            let ct = CancellationToken::new();
            let snapshot = engine
                .start_pin_bind_async(Some("not-an-ip"), 0, "TestPC", &ct)
                .await
                .unwrap();
            assert_eq!(snapshot.state, "error");
            assert_eq!(snapshot.message, "手机 IPv4 地址格式无效。");
        });
    }

    #[test]
    fn cancel_pin_bind_sets_idle_message() {
        let temp = TempDir::new();
        let engine =
            ModemShareEngine::new(&temp.combine("modem_trust.json"), None).unwrap();
        let rt = runtime();
        rt.block_on(async {
            let snapshot = engine.cancel_pin_bind_async().await;
            assert_eq!(snapshot.state, "idle");
            assert_eq!(snapshot.message, "已取消绑定。");
        });
    }

    #[test]
    fn unknown_mac_is_zero_and_device_json_contains_no_trailing_marker() {
        assert_eq!(unknown_mac_address(), vec!["00"; 6].join(":"));
        let key = [0x42u8; 32];
        let json = build_device_id_json(
            "retAuthInfo",
            "uuid",
            "FE00ABCD",
            "192.168.1.2",
            100,
            7,
            &key,
            "ohosAnonymousUid",
        )
        .unwrap();
        assert!(json.contains("\"TECmd\":\"retAuthInfo\""));
        assert!(json.contains("\"normalizedData\":\""));
        assert!(verify_normalized_data_true(
            &key,
            &format!(
                "{{\"normalizedData\":\"{}\"}}",
                hex_upper(
                    &SoftBusModemCrypto::encrypt_raw_aes_gcm(&key, b"true").unwrap()
                )
            )
        ));
        let info = build_device_info_json(
            5,
            "PC",
            "FE00ABCD",
            "uuid",
            "netid",
            "192.168.137.1",
            "ohosAnonymousUid",
            100,
            &unknown_mac_address(),
            &unknown_mac_address(),
            &unknown_mac_address(),
        );
        assert!(info.contains("\"AUTH_PORT\":39778"));
        assert!(info.contains("\"SESSION_PORT\":40742"));
        assert!(info.contains("\"PROXY_PORT\":40743"));
        assert!(info.contains("\"OFFLINE_CODE\":\"AAAAAA==\""));
    }

    #[test]
    fn traffic_notification_redacts_raw_byte_counts_to_units() {
        let text = format_traffic_notification(1024 * 1024, 2048);
        assert!(text.contains("1.00 MB"));
        assert!(text.contains("2.0 KB"));
        assert!(!text.contains("1048576"));
        let zero = format_traffic_notification(-5, 0);
        assert!(zero.contains("0 B"));
    }

    #[test]
    fn tdc_aes_gcm_nonce_layout_round_trips_through_core_decrypt() {
        let key = [0x11u8; 32];
        let mut iv = [0u8; 12];
        iv[..4].copy_from_slice(&7i32.to_le_bytes());
        let plain = b"tdc-test-payload";
        let tail = aes256_gcm_encrypt_nonce(&key, &iv, plain).unwrap();
        let mut enc = iv.to_vec();
        enc.extend_from_slice(&tail);
        let decrypted = SoftBusModemCrypto::decrypt_raw_aes_gcm(&key, &enc).unwrap();
        assert_eq!(decrypted, plain);
        assert!(SoftBusModemCrypto::decrypt_raw_aes_gcm(&key, &enc[..enc.len() - 1]).is_err());
    }

    #[test]
    fn aes256_gcm_nonce_is_byte_compatible_with_core_golden_impl() {
        let mut rng = rand::thread_rng();
        let mut lengths = vec![0usize, 1, 2, 7, 15, 16, 17, 31, 32, 33, 63, 64, 127, 255, 1024];
        for _ in 0..64 {
            lengths.push((rand::random::<u16>() % 512) as usize);
        }
        for len in lengths {
            let mut key = [0u8; 32];
            rng.fill_bytes(&mut key);
            let mut plain = vec![0u8; len];
            rng.fill_bytes(&mut plain);

            let golden = SoftBusModemCrypto::encrypt_raw_aes_gcm(&key, &plain).unwrap();
            let iv: [u8; 12] = golden[..12].try_into().unwrap();
            let golden_tail = &golden[12..];
            let ours = aes256_gcm_encrypt_nonce(&key, &iv, &plain).unwrap();
            assert_eq!(ours.as_slice(), golden_tail, "byte mismatch at len={}", len);

            let mut wire = iv.to_vec();
            wire.extend_from_slice(&ours);
            let decrypted = SoftBusModemCrypto::decrypt_raw_aes_gcm(&key, &wire).unwrap();
            assert_eq!(decrypted, plain, "round trip mismatch at len={}", len);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wait_cell_concurrent_try_set_and_wait_never_loses_wakeup() {
        let mut lost_wakeups = 0usize;
        for iteration in 0..1000usize {
            let cell: WaitCell<usize> = WaitCell::new();
            let waiter_cell = cell.clone();
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let waiter_barrier = Arc::clone(&barrier);
            let setter_barrier = Arc::clone(&barrier);
            let waiter = tokio::spawn(async move {
                waiter_barrier.wait().await;
                tokio::time::timeout(Duration::from_secs(1), waiter_cell.wait())
                    .await
                    .ok()
            });
            let setter = tokio::spawn(async move {
                setter_barrier.wait().await;
                cell.try_set(iteration);
            });
            let value = waiter.await.unwrap();
            setter.await.unwrap();
            if value != Some(iteration) {
                lost_wakeups += 1;
            }
        }
        assert_eq!(lost_wakeups, 0, "lost wakeups: {}", lost_wakeups);
    }
}
