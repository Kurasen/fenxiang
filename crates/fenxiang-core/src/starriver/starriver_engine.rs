// Native HarmonyOS 5/6/7 & iPad StarRiver (TCP 5684 + DFile) Bidirectional Transfer Engine
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

//! Port of `Fenxiang.Core/StarRiver/StarRiverEngine.cs`.

use crate::starriver::network_filter;
use crate::starriver::starriver_crypto::*;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs8::DecodePublicKey;
use rsa::RsaPublicKey;
use serde_json::Value;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, File};
use std::future::Future;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

pub const PKG_NAME: &str = "ohos.InterConnection.iShare";
pub const AUTH_BUS_NAME: &str = "IShareEcologyAuthSession";
const CHANNEL_BYTES: u32 = 0xFFFF_0004;
const PEER_META_FRAME: u32 = 0xFFFF_0002;
const PEER_META_ACK_FRAME: u32 = 0xFFFF_0008;
const PEER_META_ACK_BYTES: &[u8] = b"META_DEVICE_INFO_ACK\0";
const DEVICE_TYPE_PC: i32 = 12;

const GALLERY_EXTS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic", "heif", "dng", "tif", "tiff", "avif",
    "mp4", "mov", "mkv", "avi", "3gp", "m4v", "webm", "flv", "wmv", "mpg", "mpeg", "ts",
];

const RESERVED_WIN_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

#[derive(Debug, Clone)]
pub struct StarRiverIncomingOffer {
    pub session_id: String,
    pub peer_ip: String,
    pub peer_name: String,
    pub file_count: i32,
    pub folder_count: i32,
    pub total_bytes: i64,
    pub peer_apple: bool,
}

#[derive(Debug, Clone)]
pub struct StarRiverTransferProgress {
    pub direction: String,
    pub peer_name: String,
    pub peer_ip: String,
    pub current_file: String,
    pub bytes_transferred: i64,
    pub total_bytes: i64,
    pub speed_mbps: f64,
    pub completed: bool,
    pub success: bool,
    pub status_message: String,
}

#[derive(Debug, Clone)]
pub struct StarRiverReceiveResult {
    pub saved_files: Vec<String>,
    pub total_bytes: i64,
    pub clipboard_text: Option<String>,
    pub elapsed_ms: i64,
    pub transfer_ms: i64,
    pub cipher: String,
}

#[derive(Debug, Clone)]
pub struct StarRiverSendResult {
    pub sent_files: Vec<String>,
    pub total_bytes: i64,
    pub elapsed_ms: i64,
}

#[derive(Clone, Default)]
pub struct CancellationToken {
    flag: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
    }
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

type OfferFuture = Pin<Box<dyn Future<Output = bool> + Send>>;
type OfferHandler = Arc<dyn Fn(StarRiverIncomingOffer) -> OfferFuture + Send + Sync>;
type LogHandler = Arc<dyn Fn(String) + Send + Sync>;
type ProgressHandler = Arc<dyn Fn(StarRiverTransferProgress) + Send + Sync>;
type ReceiveCompletedHandler =
    Arc<dyn Fn(String, String, StarRiverReceiveResult) + Send + Sync>;
type ReceiveFailedHandler = Arc<dyn Fn(String, String) + Send + Sync>;

// =========================================================================
// BufferedTcpChannel
// =========================================================================

struct BufferedTcpChannel {
    stream: TcpStream,
    buf: Vec<u8>,
    head: usize,
    tail: usize,
    peer_ip: String,
    local_ip: String,
    is_eof: bool,
}

impl BufferedTcpChannel {
    fn extract_ipv4(addr: Option<SocketAddr>) -> String {
        match addr {
            Some(SocketAddr::V4(v4)) => v4.ip().to_string(),
            Some(SocketAddr::V6(v6)) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    v4.to_string()
                } else {
                    v6.ip().to_string()
                }
            }
            None => "0.0.0.0".to_string(),
        }
    }

    fn from_accepted(stream: TcpStream) -> Result<Self, StarRiverError> {
        let peer_ip = Self::extract_ipv4(stream.peer_addr().ok());
        let local_ip = Self::extract_ipv4(stream.local_addr().ok());
        let _ = stream.set_nodelay(true);
        Ok(Self {
            stream,
            buf: vec![0u8; 2 * 1024 * 1024],
            head: 0,
            tail: 0,
            peer_ip,
            local_ip,
            is_eof: false,
        })
    }

    async fn connect_async(
        ip: &str,
        port: i32,
        timeout_ms: u64,
        ct: &CancellationToken,
    ) -> Result<Self, StarRiverError> {
        let addr_ip: IpAddr = ip
            .parse()
            .map_err(|e: std::net::AddrParseError| StarRiverError::argument(e.to_string()))?;
        let addr = SocketAddr::new(addr_ip, port as u16);
        if ct.is_cancelled() {
            return Err(StarRiverError::operation_canceled("The operation was canceled."));
        }
        let connect_fut = TcpStream::connect(addr);
        let res = tokio::select! {
            r = tokio::time::timeout(Duration::from_millis(timeout_ms), connect_fut) => r,
            _ = wait_for_cancel(ct) => {
                return Err(StarRiverError::operation_canceled("The operation was canceled."));
            }
        };
        let stream = match res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(StarRiverError::io(e.to_string())),
            Err(_) => return Err(StarRiverError::timeout("连接超时")),
        };
        let _ = stream.set_nodelay(true);
        let local_ip = Self::extract_ipv4(stream.local_addr().ok());
        Ok(Self {
            stream,
            buf: vec![0u8; 2 * 1024 * 1024],
            head: 0,
            tail: 0,
            peer_ip: ip.to_string(),
            local_ip,
            is_eof: false,
        })
    }

    fn pending_count(&self) -> usize {
        self.tail.saturating_sub(self.head)
    }

    async fn write_async(
        &mut self,
        data: &[u8],
        ct: &CancellationToken,
    ) -> Result<(), StarRiverError> {
        if ct.is_cancelled() {
            return Err(StarRiverError::operation_canceled("The operation was canceled."));
        }
        self.stream
            .write_all(data)
            .await
            .map_err(|e| StarRiverError::io(e.to_string()))
    }

    fn ensure_writable(&mut self, min_free: usize) {
        if self.head == self.tail {
            self.head = 0;
            self.tail = 0;
            return;
        }
        if self.buf.len() - self.tail < min_free {
            let count = self.pending_count();
            self.buf.copy_within(self.head..self.tail, 0);
            self.head = 0;
            self.tail = count;
            if self.buf.len() - self.tail < min_free {
                let new_size = std::cmp::max(self.buf.len() * 2, self.tail + min_free);
                let mut new_buf = vec![0u8; new_size];
                new_buf[..self.tail].copy_from_slice(&self.buf[..self.tail]);
                self.buf = new_buf;
            }
        }
    }

    /// Mirrors C# `HasQueuedOrSocketData`; any non-blocking bytes read are kept in the buffer.
    fn has_queued_or_socket_data(&mut self) -> bool {
        if self.pending_count() > 0 {
            return true;
        }
        self.ensure_writable(65536);
        let tail = self.tail;
        match self.stream.try_read(&mut self.buf[tail..]) {
            Ok(0) => {
                self.is_eof = true;
                false
            }
            Ok(n) => {
                self.tail += n;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(_) => {
                self.is_eof = true;
                false
            }
        }
    }

    async fn fill_pending(
        &mut self,
        timeout_ms: i64,
        ct: &CancellationToken,
    ) -> Result<usize, StarRiverError> {
        if self.is_eof {
            return Ok(0);
        }
        self.ensure_writable(65536);
        if timeout_ms <= 0 {
            let tail = self.tail;
            return match self.stream.try_read(&mut self.buf[tail..]) {
                Ok(0) => {
                    self.is_eof = true;
                    Ok(0)
                }
                Ok(n) => {
                    self.tail += n;
                    Ok(n)
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(0),
                Err(_) => {
                    self.is_eof = true;
                    Ok(0)
                }
            };
        }

        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        while Instant::now() < deadline && !ct.is_cancelled() {
            let rem = deadline.saturating_duration_since(Instant::now());
            let wait = std::cmp::min(rem, Duration::from_millis(250));
            if wait.is_zero() {
                break;
            }
            let ready = tokio::select! {
                _ = tokio::time::sleep(wait) => false,
                r = self.stream.readable() => r.is_ok(),
            };
            if ready {
                self.ensure_writable(65536);
                let tail = self.tail;
                match self.stream.try_read(&mut self.buf[tail..]) {
                    Ok(0) => {
                        self.is_eof = true;
                        return Ok(0);
                    }
                    Ok(n) => {
                        self.tail += n;
                        return Ok(n);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        self.is_eof = true;
                        return Ok(0);
                    }
                }
            }
        }
        Ok(0)
    }

    async fn try_read_frame_async(
        &mut self,
        timeout_ms: i64,
        ct: &CancellationToken,
    ) -> Result<Option<Vec<u8>>, StarRiverError> {
        let sw = Instant::now();
        loop {
            if self.pending_count() >= FRAME_HEADER_SIZE {
                let hdr = frame_decode(&self.buf[self.head..self.head + FRAME_HEADER_SIZE])?;
                let total = FRAME_HEADER_SIZE + hdr.len as usize;
                if self.pending_count() >= total {
                    let frame = self.buf[self.head..self.head + total].to_vec();
                    self.head += total;
                    return Ok(Some(frame));
                }
            }
            let rem = timeout_ms - sw.elapsed().as_millis() as i64;
            if rem <= 0 || self.is_eof {
                return Ok(None);
            }
            let got = self.fill_pending(rem, ct).await?;
            if got == 0 {
                return Ok(None);
            }
        }
    }

    async fn read_frame_async(
        &mut self,
        timeout_ms: i64,
        ct: &CancellationToken,
    ) -> Result<Vec<u8>, StarRiverError> {
        match self.try_read_frame_async(timeout_ms, ct).await? {
            Some(f) => Ok(f),
            None => Err(StarRiverError::timeout(if self.is_eof {
                "连接被对端关闭"
            } else {
                "等待协议帧超时"
            })),
        }
    }

    async fn try_read_dfile_async(
        &mut self,
        timeout_ms: i64,
        ct: &CancellationToken,
    ) -> Result<Option<Vec<u8>>, StarRiverError> {
        let sw = Instant::now();
        loop {
            if self.pending_count() >= 8 {
                let size =
                    ((self.buf[self.head + 6] as usize) << 8) | self.buf[self.head + 7] as usize;
                let total = 8 + size;
                if self.pending_count() >= total {
                    let frame = self.buf[self.head..self.head + total].to_vec();
                    self.head += total;
                    return Ok(Some(frame));
                }
            }
            let rem = timeout_ms - sw.elapsed().as_millis() as i64;
            if rem <= 0 || self.is_eof {
                return Ok(None);
            }
            let got = self.fill_pending(rem, ct).await?;
            if got == 0 {
                return Ok(None);
            }
        }
    }

    async fn try_read_dfile_into_async(
        &mut self,
        destination: &mut [u8],
        timeout_ms: i64,
        ct: &CancellationToken,
    ) -> Result<usize, StarRiverError> {
        let sw = Instant::now();
        loop {
            if self.pending_count() >= 8 {
                let total = 8
                    + (((self.buf[self.head + 6] as usize) << 8)
                        | self.buf[self.head + 7] as usize);
                if self.pending_count() >= total {
                    if destination.len() < total {
                        return Err(StarRiverError::invalid_data(format!(
                            "DFile frame too large: {}",
                            total
                        )));
                    }
                    destination[..total]
                        .copy_from_slice(&self.buf[self.head..self.head + total]);
                    self.head += total;
                    return Ok(total);
                }
            }
            if self.is_eof {
                return Ok(0);
            }
            let has_partial_frame = self.pending_count() > 0;

            if timeout_ms <= 0 {
                if self.has_queued_or_socket_data() {
                    continue;
                }
                return Ok(0);
            }

            if has_partial_frame {
                let effective_budget = std::cmp::max(timeout_ms, 100);
                let mut idle_sw = Instant::now();
                loop {
                    if self.pending_count() >= 8 {
                        let total = 8
                            + (((self.buf[self.head + 6] as usize) << 8)
                                | self.buf[self.head + 7] as usize);
                        if self.pending_count() >= total {
                            if destination.len() < total {
                                return Err(StarRiverError::invalid_data(format!(
                                    "DFile frame too large: {}",
                                    total
                                )));
                            }
                            destination[..total]
                                .copy_from_slice(&self.buf[self.head..self.head + total]);
                            self.head += total;
                            return Ok(total);
                        }
                    }
                    if self.is_eof {
                        return Ok(0);
                    }
                    let idle_rem = timeout_ms - idle_sw.elapsed().as_millis() as i64;
                    let budget_rem = effective_budget - sw.elapsed().as_millis() as i64;
                    if idle_rem <= 0 || budget_rem <= 0 {
                        return Ok(0);
                    }
                    let got = self
                        .fill_pending(std::cmp::min(idle_rem, budget_rem), ct)
                        .await?;
                    if got == 0 {
                        return Ok(0);
                    }
                    idle_sw = Instant::now();
                }
            }

            let rem = timeout_ms - sw.elapsed().as_millis() as i64;
            if rem <= 0 {
                return Ok(0);
            }
            let got = self.fill_pending(rem, ct).await?;
            if got == 0 {
                return Ok(0);
            }
        }
    }

    fn try_pop_bytes_frame(
        &mut self,
        byte_key: &[u8],
    ) -> Result<Option<(u32, Vec<u8>)>, StarRiverError> {
        const PREFIX: usize = 16;
        const MAX_SIZE: usize = 8 * 1024 * 1024;
        if self.pending_count() < PREFIX {
            return Ok(None);
        }
        let head = &self.buf[self.head..self.head + PREFIX];
        let magic = u32::from_le_bytes(head[0..4].try_into().unwrap());
        let seq = u32::from_le_bytes(head[4..8].try_into().unwrap());
        let size = u32::from_le_bytes(head[12..16].try_into().unwrap()) as usize;
        if magic != FRAME_MAGIC_WORD || size < 13 || size > MAX_SIZE {
            return Err(StarRiverError::invalid_data(format!(
                "Bad byte channel frame magic=0x{:08X} size={}",
                magic, size
            )));
        }
        if self.pending_count() < PREFIX + size {
            return Ok(None);
        }
        let nonce_start = self.head + PREFIX;
        let plain = aes256_gcm_decrypt12(
            byte_key,
            &self.buf[nonce_start..nonce_start + 12],
            &self.buf[nonce_start + 12..self.head + PREFIX + size],
            &[],
        )?;
        self.head += PREFIX + size;
        Ok(Some((seq, plain)))
    }

    async fn try_read_bytes_frame_async(
        &mut self,
        byte_key: &[u8],
        timeout_ms: i64,
        ct: &CancellationToken,
    ) -> Result<Option<(u32, Vec<u8>)>, StarRiverError> {
        let sw = Instant::now();
        loop {
            if let Some(item) = self.try_pop_bytes_frame(byte_key)? {
                return Ok(Some(item));
            }
            let rem = timeout_ms - sw.elapsed().as_millis() as i64;
            if rem <= 0 || self.is_eof {
                return Ok(None);
            }
            let got = self.fill_pending(rem, ct).await?;
            if got == 0 {
                return Ok(None);
            }
        }
    }

    async fn graceful_close(&mut self, drain_ms: u64) {
        let _ = self.stream.shutdown().await;
        let sw = Instant::now();
        let mut dump = [0u8; 4096];
        while sw.elapsed().as_millis() < drain_ms as u128 {
            match tokio::time::timeout(Duration::from_millis(30), self.stream.readable()).await {
                Ok(Ok(())) => match self.stream.try_read(&mut dump) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                },
                _ => break,
            }
        }
    }
}

// =========================================================================
// StarRiverEngine
// =========================================================================

struct EngineInner {
    identity: StarRiverIdentity,
    display_name: String,
    get_receive_dir: Arc<dyn Fn() -> String + Send + Sync>,
    resolve_peer_name: Arc<dyn Fn(&str) -> Option<String> + Send + Sync>,
    on_clipboard_received: Arc<dyn Fn(String) + Send + Sync>,
    on_incoming_offer: Mutex<Option<OfferHandler>>,
    progress_changed: Mutex<Vec<ProgressHandler>>,
    receive_completed: Mutex<Vec<ReceiveCompletedHandler>>,
    receive_failed: Mutex<Vec<ReceiveFailedHandler>>,
    log_message: Mutex<Vec<LogHandler>>,
    listener: Mutex<Option<Arc<TcpListener>>>,
    listen_port: AtomicI32,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    server_tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    cancel: Mutex<Option<CancellationToken>>,
}

impl EngineInner {
    fn log(&self, message: impl Into<String>) {
        let msg = message.into();
        let handlers = self.log_message.lock().unwrap().clone();
        for h in handlers {
            h(msg.clone());
        }
    }

    fn progress(&self, p: StarRiverTransferProgress) {
        let handlers = self.progress_changed.lock().unwrap().clone();
        for h in handlers {
            h(p.clone());
        }
    }

    fn receive_completed(&self, peer_name: String, peer_ip: String, result: StarRiverReceiveResult) {
        let handlers = self.receive_completed.lock().unwrap().clone();
        for h in handlers {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                h(peer_name.clone(), peer_ip.clone(), result.clone());
            }));
        }
    }

    fn receive_failed(&self, stage: String, error_type: String) {
        let handlers = self.receive_failed.lock().unwrap().clone();
        for h in handlers {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                h(stage.clone(), error_type.clone());
            }));
        }
    }

    fn stop(&self) {
        if let Some(c) = self.cancel.lock().unwrap().take() {
            c.cancel();
        }
        if let Some(t) = self.accept_task.lock().unwrap().take() {
            t.abort();
        }
        self.listener.lock().unwrap().take();
        let tasks: Vec<_> = self.server_tasks.lock().unwrap().drain(..).collect();
        for t in tasks {
            t.abort();
        }
    }
}

#[derive(Clone)]
pub struct StarRiverEngine {
    inner: Arc<EngineInner>,
}

impl StarRiverEngine {
    pub fn new<G, R, C>(
        identity: StarRiverIdentity,
        display_name: &str,
        get_receive_dir: G,
        resolve_peer_name: R,
        on_clipboard_received: C,
    ) -> Self
    where
        G: Fn() -> String + Send + Sync + 'static,
        R: Fn(&str) -> Option<String> + Send + Sync + 'static,
        C: Fn(String) + Send + Sync + 'static,
    {
        let trimmed = display_name.trim();
        let name = if display_name.trim().is_empty() {
            std::env::var("COMPUTERNAME")
                .or_else(|_| std::env::var("HOSTNAME"))
                .unwrap_or_default()
        } else {
            trimmed.to_string()
        };
        Self {
            inner: Arc::new(EngineInner {
                identity,
                display_name: name,
                get_receive_dir: Arc::new(get_receive_dir),
                resolve_peer_name: Arc::new(resolve_peer_name),
                on_clipboard_received: Arc::new(on_clipboard_received),
                on_incoming_offer: Mutex::new(None),
                progress_changed: Mutex::new(Vec::new()),
                receive_completed: Mutex::new(Vec::new()),
                receive_failed: Mutex::new(Vec::new()),
                log_message: Mutex::new(Vec::new()),
                listener: Mutex::new(None),
                listen_port: AtomicI32::new(0),
                accept_task: Mutex::new(None),
                server_tasks: Arc::new(Mutex::new(Vec::new())),
                cancel: Mutex::new(None),
            }),
        }
    }

    pub fn on_incoming_offer<F, Fut>(&self, handler: F)
    where
        F: Fn(StarRiverIncomingOffer) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = bool> + Send + 'static,
    {
        let boxed: OfferHandler = Arc::new(move |offer| Box::pin(handler(offer)));
        *self.inner.on_incoming_offer.lock().unwrap() = Some(boxed);
    }

    pub fn on_progress_changed<F: Fn(StarRiverTransferProgress) + Send + Sync + 'static>(
        &self,
        handler: F,
    ) {
        self.inner
            .progress_changed
            .lock()
            .unwrap()
            .push(Arc::new(handler));
    }

    pub fn on_receive_completed<
        F: Fn(String, String, StarRiverReceiveResult) + Send + Sync + 'static,
    >(
        &self,
        handler: F,
    ) {
        self.inner
            .receive_completed
            .lock()
            .unwrap()
            .push(Arc::new(handler));
    }

    pub fn on_receive_failed<F: Fn(String, String) + Send + Sync + 'static>(&self, handler: F) {
        self.inner
            .receive_failed
            .lock()
            .unwrap()
            .push(Arc::new(handler));
    }

    pub fn on_log_message<F: Fn(String) + Send + Sync + 'static>(&self, handler: F) {
        self.inner
            .log_message
            .lock()
            .unwrap()
            .push(Arc::new(handler));
    }

    pub fn listen_port(&self) -> i32 {
        self.inner.listen_port.load(Ordering::SeqCst)
    }

    pub fn start_server(&self, preferred_port: i32) -> Result<i32, StarRiverError> {
        if self.inner.listener.lock().unwrap().is_some() {
            return Ok(self.inner.listen_port.load(Ordering::SeqCst));
        }
        let listener = match bind_tcp_listener(Ipv4Addr::UNSPECIFIED, preferred_port) {
            Ok(l) => l,
            Err(_) => bind_tcp_listener(Ipv4Addr::UNSPECIFIED, 0)?,
        };
        let port = listener
            .local_addr()
            .map_err(|e| StarRiverError::io(e.to_string()))?
            .port() as i32;
        let listener = Arc::new(listener);
        *self.inner.listener.lock().unwrap() = Some(listener.clone());
        self.inner.listen_port.store(port, Ordering::SeqCst);
        let cancel = CancellationToken::new();
        *self.inner.cancel.lock().unwrap() = Some(cancel.clone());
        let inner = self.inner.clone();
        let accept_handle = tokio::spawn(async move {
            accept_loop(inner, listener, cancel).await;
        });
        *self.inner.accept_task.lock().unwrap() = Some(accept_handle);
        self.inner
            .log(format!("[5684服务] TCP 监听 0.0.0.0:{} 已就绪", port));
        Ok(port)
    }

    pub fn stop_server(&self) {
        self.inner.stop();
    }

    pub async fn send_files_async(
        &self,
        peer_ip: &str,
        peer_port: i32,
        peer_name: &str,
        paths: &[String],
        ct: &CancellationToken,
    ) -> Result<StarRiverSendResult, StarRiverError> {
        let inner = self.inner.clone();
        send_files_impl(inner, peer_ip, peer_port, peer_name, paths, ct).await
    }
}

impl Drop for StarRiverEngine {
    fn drop(&mut self) {
        self.inner.stop();
    }
}

fn bind_tcp_listener(ip: Ipv4Addr, port: i32) -> Result<TcpListener, StarRiverError> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| StarRiverError::io(e.to_string()))?;
    let _ = socket.set_reuse_address(true);
    let addr: SocketAddr = SocketAddr::new(IpAddr::V4(ip), port as u16);
    socket
        .bind(&addr.into())
        .map_err(|e| StarRiverError::io(e.to_string()))?;
    socket
        .listen(32)
        .map_err(|e| StarRiverError::io(e.to_string()))?;
    socket
        .set_nonblocking(true)
        .map_err(|e| StarRiverError::io(e.to_string()))?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener).map_err(|e| StarRiverError::io(e.to_string()))
}

async fn wait_for_cancel(ct: &CancellationToken) {
    while !ct.is_cancelled() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn accept_loop(
    inner: Arc<EngineInner>,
    listener: Arc<TcpListener>,
    cancel: CancellationToken,
) {
    while !cancel.is_cancelled() {
        let (stream, remote) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => break,
        };
        let addr = remote.ip();
        let subnets = network_filter::get_active_physical_subnets(16);
        if !addr.is_loopback() && !network_filter::is_from_local_subnet(addr, &subnets) {
            inner.log(format!("[5684服务] 拒绝非局域网连接: {}", addr));
            drop(stream);
            continue;
        }
        let inner2 = inner.clone();
        let cancel2 = cancel.clone();
        let handle = tokio::spawn(async move {
            handle_incoming_client(inner2, stream, cancel2).await;
        });
        let mut tasks = inner.server_tasks.lock().unwrap();
        tasks.retain(|t| !t.is_finished());
        tasks.push(handle);
    }
}

struct IncomingState {
    handshake_done: bool,
    data_channel_connected: bool,
}

async fn handle_incoming_client(
    inner: Arc<EngineInner>,
    stream: TcpStream,
    cancel: CancellationToken,
) {
    let mut channel = match BufferedTcpChannel::from_accepted(stream) {
        Ok(c) => c,
        Err(_) => return,
    };
    let peer_ip = channel.peer_ip.clone();
    let mut peer_name = (inner.resolve_peer_name)(&peer_ip).unwrap_or_else(|| peer_ip.clone());
    let mut state = IncomingState {
        handshake_done: false,
        data_channel_connected: false,
    };
    let outcome = handle_incoming_inner(
        &inner,
        &mut channel,
        &peer_ip,
        &mut peer_name,
        &mut state,
        &cancel,
    )
    .await;
    if let Err(err) = outcome {
        if state.handshake_done {
            inner.log(format!("[5684接收] 失败 ({}): {}", peer_name, err));
            inner.progress(StarRiverTransferProgress {
                direction: "recv".to_string(),
                peer_name: peer_name.clone(),
                peer_ip: peer_ip.clone(),
                current_file: String::new(),
                bytes_transferred: 0,
                total_bytes: 0,
                speed_mbps: 0.0,
                completed: true,
                success: false,
                status_message: format!("接收失败: {}", err),
            });
            let stage = if state.data_channel_connected {
                "transfer"
            } else {
                "data_connect"
            };
            inner.receive_failed(stage.to_string(), err.exception_name().to_string());
        } else {
            inner.log(format!("[5684探针] 连接结束 ({}): {}", peer_name, err));
            if !(channel.is_eof && err.exception_name() == "TimeoutException") {
                inner.receive_failed(
                    "handshake".to_string(),
                    err.exception_name().to_string(),
                );
            }
        }
    }
}

async fn handle_incoming_inner(
    inner: &Arc<EngineInner>,
    channel: &mut BufferedTcpChannel,
    peer_ip: &str,
    peer_name: &mut String,
    state: &mut IncomingState,
    cancel: &CancellationToken,
) -> Result<(), StarRiverError> {
    inner.log(format!("[5684接收] 收到连接: {} ({})", peer_name, peer_ip));
    let mut session = accept_handshake(inner, channel, peer_name, cancel).await?;
    state.handshake_done = true;
    *peer_name = session.peer_name.clone();

    let offer = StarRiverIncomingOffer {
        session_id: random_hex(4),
        peer_ip: peer_ip.to_string(),
        peer_name: peer_name.clone(),
        file_count: session.file_count,
        folder_count: session.folder_count,
        total_bytes: session.total_bytes,
        peer_apple: session.peer_apple,
    };
    let accepted = {
        let handler = inner.on_incoming_offer.lock().unwrap().clone();
        match handler {
            Some(h) => h(offer).await,
            None => true,
        }
    };
    session.accepted = accepted;

    let res = run_receive_session(inner, channel, &mut session, cancel).await;
    state.data_channel_connected = session.data_channel_connected;
    let result = res?;
    if !accepted {
        inner.log(format!("[5684接收] 已拒绝来自 {} 的分享", peer_name));
        return Ok(());
    }
    let summary = if !result.saved_files.is_empty() {
        format!(
            "已接收 {} 个文件 ({}) · 来自 {}",
            result.saved_files.len(),
            format_bytes(result.total_bytes),
            peer_name
        )
    } else if let Some(clip) = &result.clipboard_text {
        format!(
            "已同步剪贴板 ({} 字) · 来自 {}",
            clip.encode_utf16().count(),
            peer_name
        )
    } else {
        format!("接收完成 · 来自 {}", peer_name)
    };
    inner.log(format!("[5684接收] {}", summary));
    let first_file = result.saved_files.first().cloned().unwrap_or_default();
    inner.progress(StarRiverTransferProgress {
        direction: "recv".to_string(),
        peer_name: peer_name.clone(),
        peer_ip: peer_ip.to_string(),
        current_file: first_file,
        bytes_transferred: result.total_bytes,
        total_bytes: result.total_bytes,
        speed_mbps: 0.0,
        completed: true,
        success: true,
        status_message: summary,
    });
    inner.receive_completed(peer_name.clone(), peer_ip.to_string(), result);
    Ok(())
}

struct ReceiveSession {
    file_count: i32,
    folder_count: i32,
    total_bytes: i64,
    session_key: Vec<u8>,
    peer_ip: String,
    peer_name: String,
    peer_apple: bool,
    accepted: bool,
    data_channel_connected: bool,
}

async fn accept_handshake(
    inner: &Arc<EngineInner>,
    channel: &mut BufferedTcpChannel,
    fallback_name: &str,
    cancel: &CancellationToken,
) -> Result<ReceiveSession, StarRiverError> {
    // Stage 1: Opening frame (CODE=4), discarding up to 6 Huawei Account AUTH_START_STATE (mod=1) frames
    let mut peer_apple = false;
    let mut auth_rounds = 0u32;
    loop {
        let opening = channel.read_frame_async(25000, cancel).await?;
        let hdr = frame_decode(&opening)?;
        let mod_ = hdr.module;
        let body_len = if opening.len() > FRAME_HEADER_SIZE
            && opening[opening.len() - 1] == 0
        {
            opening.len() - FRAME_HEADER_SIZE - 1
        } else {
            opening.len() - FRAME_HEADER_SIZE
        };
        let body_bytes = &opening[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + body_len];
        let root: Value = serde_json::from_slice(body_bytes)
            .map_err(|e| StarRiverError::json(e.to_string()))?;
        let obj = root
            .as_object()
            .ok_or_else(|| StarRiverError::json("The JSON value could not be converted to Object."))?;
        let code_is_4 = obj
            .get("CODE")
            .map(|v| v.is_number() && v.as_i64() == Some(4))
            .unwrap_or(false);
        if code_is_4 {
            if obj.get("PKG_NAME").and_then(|v| v.as_str()) == Some("com.huawei.nearby") {
                peer_apple = true;
            }
            break;
        }
        if obj.contains_key("AUTH_START_STATE") || mod_ == 1 {
            inner.log(format!(
                "[5684探针] 忽略华为账号认证帧 #{} (mod={})",
                auth_rounds + 1,
                mod_
            ));
            auth_rounds += 1;
            if auth_rounds > 6 {
                return Err(StarRiverError::invalid_operation("认证帧轮次过多"));
            }
            continue;
        }
        return Err(StarRiverError::invalid_operation(format!(
            "不支持的开场请求 (mod={})",
            mod_
        )));
    }

    // Send Opening ACK (mod=8, seq=0, flags=1)
    let id_lower = inner.identity.identity_v2().to_lowercase();
    let ack_json = format!(
        "{{\"CODE\":4,\"DEVICE_ID\":\"{}\",\"PEER_NETWORK_ID\":\"{}\",\"API_VERSION\":2,\"PKG_NAME\":\"{}\",\"SRC_BUS_NAME\":\"{}\",\"DST_BUS_NAME\":\"{}\",\"REQ_ID\":\"0\",\"MTU_SIZE\":39968,\"ROUTE_TYPE\":2}}\0",
        id_lower, id_lower, PKG_NAME, PKG_NAME, AUTH_BUS_NAME
    );
    let ack_frame = frame_encode(8, 0, 1, ack_json.as_bytes(), false)?;
    channel.write_async(&ack_frame, cancel).await?;

    // Stage 2: Capability Request -> Reply Tag 3 -> Tag 1 = ""
    let cap_frame = channel.read_frame_async(15000, cancel).await?;
    let cap_env = open_envelope_with_meta(&cap_frame)?;
    if cap_env.mode != 0 {
        return Err(StarRiverError::invalid_data("Bad capability mode"));
    }
    let _ = require_tlv(&cap_env.body, 2)?;
    let cap_reply = tlv_encode(3, &tlv_encode(1, &[])?)?;
    let cap_reply_frame = seal_handshake_envelope(
        inner.identity.device_hash_bytes(),
        &cap_reply,
        0,
    )?;
    channel.write_async(&cap_reply_frame, cancel).await?;

    // Stage 3: Public Key Exchange (Peer Tag 6->1, Reply Tag 6->2)
    let pub_frame = channel.read_frame_async(15000, cancel).await?;
    let pub_env = open_envelope_with_meta(&pub_frame)?;
    if pub_env.mode != 0 {
        return Err(StarRiverError::invalid_data("Bad pubkey mode"));
    }
    let peer_der = require_tlv(&require_tlv(&pub_env.body, 6)?, 1)?;
    let peer_rsa = RsaPublicKey::from_public_key_der(&peer_der)
        .map_err(|e| StarRiverError::cryptographic(e.to_string()))?;

    let my_pub_tlv = tlv_encode(6, &tlv_encode(2, inner.identity.public_der())?)?;
    let my_pub_frame = seal_handshake_envelope(
        inner.identity.device_hash_bytes(),
        &my_pub_tlv,
        0,
    )?;
    channel.write_async(&my_pub_frame, cancel).await?;

    // Stage 4: RSA-OAEP Challenge
    let chal_frame = channel.read_frame_async(15000, cancel).await?;
    let chal_env = open_envelope_with_meta(&chal_frame)?;
    if chal_env.mode != 3 {
        return Err(StarRiverError::invalid_data("Bad challenge mode"));
    }
    let chal_plain = rsa_oaep_decrypt(inner.identity.rsa(), &chal_env.body, false)?;
    let chal48 = require_tlv(&require_tlv(&chal_plain, 6)?, 3)?;
    if chal48.len() != 48 {
        return Err(StarRiverError::invalid_data(format!(
            "Challenge length {} != 48",
            chal48.len()
        )));
    }
    let session_key = random_bytes(32);
    let enc_session = aes256_gcm_encrypt16(&chal48[16..48], &chal48[0..16], &session_key)?;
    let chal_reply_plain = tlv_encode(6, &tlv_encode(4, &enc_session)?)?;
    let chal_reply_ct = rsa_oaep_encrypt(&peer_rsa, &chal_reply_plain, false)?;
    let chal_reply_frame = seal_rsa_envelope(
        inner.identity.device_hash_bytes(),
        &chal_reply_ct,
        0,
    )?;
    channel.write_async(&chal_reply_frame, cancel).await?;

    // Stage 5: Encrypted Offer (Tag 7)
    let offer_frame = channel.read_frame_async(24000, cancel).await?;
    let offer_plain = open_encrypted_channel_frame(&offer_frame, &session_key)?;
    let offer_tlv = require_tlv(&offer_plain, 7)?;

    let mut tag3: i32 = 0;
    let mut tag6: i32 = 0;
    let mut folders: i32 = 0;
    let mut total_bytes: i64 = 0;
    let mut sender_name = fallback_name.to_string();
    for (t, v) in tlv_list(&offer_tlv, 64)? {
        let s = String::from_utf8_lossy(&v).into_owned();
        match t {
            2 if !s.trim().is_empty() => sender_name = s,
            3 => tag3 = s.trim().parse::<i32>().unwrap_or(0),
            4 => total_bytes = s.trim().parse::<i64>().unwrap_or(0),
            5 => folders = s.trim().parse::<i32>().unwrap_or(0),
            6 => tag6 = s.trim().parse::<i32>().unwrap_or(0),
            _ => {}
        }
    }
    let file_count = std::cmp::max(tag3, tag6);
    inner.log(format!(
        "[5684接收] 握手成功! 来自={} 文件数={} 大小={}",
        sender_name,
        file_count,
        format_bytes(total_bytes)
    ));

    Ok(ReceiveSession {
        file_count,
        folder_count: folders,
        total_bytes,
        session_key,
        peer_ip: channel.peer_ip.clone(),
        peer_name: sender_name,
        peer_apple,
        accepted: true,
        data_channel_connected: false,
    })
}

// =========================================================================
// Receive session helpers
// =========================================================================

struct ActivePart {
    clip: Option<Vec<u8>>,
    file: Option<File>,
    part_path: String,
}

impl ActivePart {
    fn new() -> Self {
        Self {
            clip: None,
            file: None,
            part_path: String::new(),
        }
    }
    fn cleanup(&mut self) {
        self.file.take();
        self.clip.take();
        if !self.part_path.is_empty() {
            let _ = fs::remove_file(&self.part_path);
            self.part_path.clear();
        }
    }
}

impl Drop for ActivePart {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct RecvState {
    expected_files: Vec<(u16, i64, String)>,
    empty_files: Vec<(u16, String)>,
    done_ids: Vec<u16>,
    saved: Vec<String>,
    clip_text: Option<String>,
    total_expected: i32,
    base_done: i32,
    done_count: i32,
    manifest_count: i32,
    pending_more: bool,
    settings_seen: bool,
    header_seen: bool,
    active_trans: Option<u16>,
    active_file_id: Option<u16>,
    part: ActivePart,
    active_final_path: String,
    active_name: String,
    active_declared: i64,
    active_written: i64,
    done_sent: bool,
    done_at: Option<Instant>,
    done_acked: bool,
    total_received: i64,
    sw_total: Instant,
    sw_transfer: Option<Instant>,
    transfer_elapsed_ms: i64,
    last_progress_emit: Option<Instant>,
    last_activity: Instant,
    last_eco_send: Option<Instant>,
    preview_acked: bool,
    tag10_replied: bool,
    meta_sent: bool,
    my_meta_seq: Option<u64>,
    peer_meta_seq: Option<u64>,
    eco_byte_seq: u32,
}

impl RecvState {
    fn new(file_count: i32) -> Self {
        Self {
            expected_files: Vec::new(),
            empty_files: Vec::new(),
            done_ids: Vec::new(),
            saved: Vec::new(),
            clip_text: None,
            total_expected: file_count,
            base_done: 0,
            done_count: 0,
            manifest_count: 0,
            pending_more: false,
            settings_seen: false,
            header_seen: false,
            active_trans: None,
            active_file_id: None,
            part: ActivePart::new(),
            active_final_path: String::new(),
            active_name: String::new(),
            active_declared: 0,
            active_written: 0,
            done_sent: false,
            done_at: None,
            done_acked: false,
            total_received: 0,
            sw_total: Instant::now(),
            sw_transfer: None,
            transfer_elapsed_ms: 0,
            last_progress_emit: None,
            last_activity: Instant::now(),
            last_eco_send: None,
            preview_acked: false,
            tag10_replied: false,
            meta_sent: false,
            my_meta_seq: None,
            peer_meta_seq: None,
            eco_byte_seq: 1,
        }
    }

    fn cleanup_active_part(&mut self) {
        self.part.cleanup();
    }

    fn materialize_empty_files(&mut self, dest_dir: &str) -> Result<(), StarRiverError> {
        let empty = std::mem::take(&mut self.empty_files);
        for (eid, ename) in empty {
            if is_clipboard_file_name(&ename) {
                self.done_ids.push(eid);
                self.done_count += 1;
                continue;
            }
            let target = resolve_safe_destination(dest_dir, &ename);
            if let Some(parent) = Path::new(&target).parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&target, b"")?;
            self.saved.push(target);
            self.done_ids.push(eid);
            self.done_count += 1;
        }
        Ok(())
    }
}

async fn finish_transaction(
    st: &mut RecvState,
    file_chan: &mut BufferedTcpChannel,
    cipher: DFileCipher,
    peer_kind: StarRiverPeerKind,
    file_key: &[u8],
    session: &ReceiveSession,
    tr: u16,
    cancel: &CancellationToken,
) -> Result<(), StarRiverError> {
    let mut pl = vec![0u8; st.done_ids.len() * 2];
    for (i, id) in st.done_ids.iter().enumerate() {
        pl[i * 2..i * 2 + 2].copy_from_slice(&id.to_be_bytes());
    }
    let done_pkt = assemble_dfile_packet(6, 0, 0, tr, &pl);
    let sealed = dfile_seal_control(cipher, peer_kind, file_key, &done_pkt)?;
    file_chan.write_async(&sealed, cancel).await?;
    st.done_sent = true;
    st.done_at = Some(Instant::now());

    let more = if st.total_expected == 0 {
        session.total_bytes > 0 && st.total_received < session.total_bytes
    } else {
        st.done_count < st.total_expected
    };
    if more {
        st.pending_more = true;
        st.expected_files.clear();
        st.empty_files.clear();
        st.done_ids.clear();
        st.header_seen = false;
        st.active_trans = None;
        st.done_sent = false;
        st.done_at = None;
        st.done_acked = false;
        st.base_done = st.done_count;
    }
    Ok(())
}

async fn run_receive_session(
    inner: &Arc<EngineInner>,
    control: &mut BufferedTcpChannel,
    session: &mut ReceiveSession,
    cancel: &CancellationToken,
) -> Result<StarRiverReceiveResult, StarRiverError> {
    let key = session.session_key.clone();
    let local_ip = control.local_ip.clone();
    let verdict = if session.accepted {
        "user_confirm"
    } else {
        "user_reject"
    };
    let verdict_plain = tlv_encode(1, &tlv_encode(1, &ascii_bytes(verdict))?)?;
    let verdict_frame = seal_encrypted_frame(
        inner.identity.device_hash_bytes(),
        &key,
        &verdict_plain,
        6,
    )?;

    if !session.accepted {
        let _ = control.write_async(&verdict_frame, cancel).await;
        return Ok(StarRiverReceiveResult {
            saved_files: Vec::new(),
            total_bytes: 0,
            clipboard_text: None,
            elapsed_ms: 0,
            transfer_ms: 0,
            cipher: String::new(),
        });
    }

    control.write_async(&verdict_frame, cancel).await?;

    let dest_dir = (inner.get_receive_dir)();
    fs::create_dir_all(&dest_dir)?;

    let mut byte_listener: Option<TcpListener> = None;
    let mut file_listener: Option<TcpListener> = None;
    let mut byte_chan: Option<BufferedTcpChannel> = None;
    let mut file_chan: Option<BufferedTcpChannel> = None;
    let mut file_port: u16 = 0;
    let mut byte_key: Option<Vec<u8>> = None;
    let mut file_key: Option<Vec<u8>> = None;
    let mut dfile_frame_buf = vec![0u8; 70000];
    let mut plain_chunk_buf = vec![0u8; 70000];

    let mut cipher = if session.peer_apple {
        DFileCipher::ChaCha20Poly1305
    } else {
        DFileCipher::Aes128Gcm
    };
    let mut peer_kind = if session.peer_apple {
        StarRiverPeerKind::Apple
    } else {
        StarRiverPeerKind::Harmony
    };

    let mut st = RecvState::new(session.file_count);

    'main: while !cancel.is_cancelled() {
        if st.done_acked
            && !st.pending_more
            && !st.expected_files.is_empty()
            && (st.done_count - st.base_done) >= st.expected_files.len() as i32
        {
            break;
        }
        if st.last_activity.elapsed().as_secs_f64() > 20.0 {
            return Err(StarRiverError::timeout(format!(
                "传输中断（空闲超时，已收 {}）",
                format_bytes(st.total_received)
            )));
        }

        let mut progressed = false;
        let mut drained = 0usize;

        // Accept pending byte/file channel sockets
        if byte_chan.is_none() && byte_listener.is_some() {
            let accepted = {
                let listener = byte_listener.as_ref().unwrap();
                tokio::time::timeout(Duration::from_millis(0), listener.accept())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            };
            if let Some((stream, _)) = accepted {
                byte_chan = Some(BufferedTcpChannel::from_accepted(stream)?);
                byte_listener = None;
                progressed = true;
                st.last_activity = Instant::now();
            }
        }
        if file_chan.is_none() && file_listener.is_some() {
            let accepted = {
                let listener = file_listener.as_ref().unwrap();
                tokio::time::timeout(Duration::from_millis(0), listener.accept())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            };
            if let Some((stream, _)) = accepted {
                file_chan = Some(BufferedTcpChannel::from_accepted(stream)?);
                session.data_channel_connected = true;
                file_listener = None;
                progressed = true;
                st.last_activity = Instant::now();
            }
        }

        // 1. Drain DFile data channel
        if file_chan.is_some() && file_key.is_some() {
            let drain_sw = Instant::now();
            while drained < 2048 && drain_sw.elapsed().as_millis() < 150 {
                let df_len = {
                    let chan = file_chan.as_mut().unwrap();
                    chan.try_read_dfile_into_async(
                        &mut dfile_frame_buf,
                        if drained == 0 { 15 } else { 0 },
                        cancel,
                    )
                    .await?
                };
                if df_len == 0 {
                    let is_eof = file_chan.as_ref().unwrap().is_eof;
                    if is_eof {
                        let done_now = !st.pending_more
                            && !st.expected_files.is_empty()
                            && (st.done_count - st.base_done)
                                >= st.expected_files.len() as i32;
                        if !done_now {
                            return Err(StarRiverError::io("对端关闭了文件通道"));
                        }
                    }
                    break;
                }
                drained += 1;
                progressed = true;
                st.last_activity = Instant::now();

                let hdr = parse_dfile_header(&dfile_frame_buf[..df_len])?;
                let (kind, flags, sess, trans, size) =
                    (hdr.kind, hdr.flags, hdr.session, hdr.trans, hdr.size);
                let fkey = file_key.as_ref().unwrap().clone();

                if kind == 8 && !st.settings_seen {
                    let payload = &dfile_frame_buf[8..8 + size];
                    let caps = settings_cipher_caps(payload);
                    let (new_cipher, new_kind) = negotiate_cipher(caps, peer_kind, payload);
                    cipher = new_cipher;
                    peer_kind = new_kind;
                    {
                        let chan = file_chan.as_mut().unwrap();
                        chan.write_async(&build_receiver_settings(65485, true), cancel)
                            .await?;
                        chan.write_async(&build_congest_frame(), cancel).await?;
                    }
                    st.settings_seen = true;
                } else if kind == 11 {
                    // CONGEST
                } else if kind == 1 && st.settings_seen {
                    let inner_plain = dfile_open_control(
                        cipher,
                        &fkey,
                        (kind, flags, sess, trans),
                        &dfile_frame_buf[8..8 + size],
                    )?;
                    let mdata = inner_plain[8..].to_vec();
                    if !st.header_seen {
                        st.pending_more = false;
                        st.done_acked = false;
                        st.done_sent = false;
                        st.done_at = None;
                        st.base_done = st.done_count;
                        st.manifest_count = if mdata.len() >= 2 {
                            u16::from_be_bytes([mdata[0], mdata[1]]) as i32
                        } else {
                            0
                        };
                        st.active_trans = Some(trans);
                        st.header_seen = true;
                    }
                    merge_manifest(&mut st.expected_files, &mut st.empty_files, &mdata);
                    let got = st.expected_files.len() + st.empty_files.len();
                    if st.manifest_count == 0 || got >= st.manifest_count as usize {
                        let mut id_buf = vec![0u8; got * 2];
                        let mut idx = 0usize;
                        for e in &st.expected_files {
                            id_buf[idx..idx + 2].copy_from_slice(&e.0.to_be_bytes());
                            idx += 2;
                        }
                        for e in &st.empty_files {
                            id_buf[idx..idx + 2].copy_from_slice(&e.0.to_be_bytes());
                            idx += 2;
                        }
                        let ack_pkt = assemble_dfile_packet(2, 0, 0, trans, &id_buf);
                        let sealed =
                            dfile_seal_control(cipher, peer_kind, &fkey, &ack_pkt)?;
                        {
                            let chan = file_chan.as_mut().unwrap();
                            chan.write_async(&sealed, cancel).await?;
                        }
                        if st.expected_files.is_empty() && !st.empty_files.is_empty() {
                            st.materialize_empty_files(&dest_dir)?;
                            let chan = file_chan.as_mut().unwrap();
                            finish_transaction(
                                &mut st,
                                chan,
                                cipher,
                                peer_kind,
                                &fkey,
                                session,
                                trans,
                                cancel,
                            )
                            .await?;
                        }
                    }
                } else if kind == 4 && st.header_seen && st.active_trans == Some(trans) {
                    if st.sw_transfer.is_none() {
                        st.sw_transfer = Some(Instant::now());
                    }
                    let (fid, _seq, content_len) = dfile_parse_chunk_into(
                        cipher,
                        &fkey,
                        &dfile_frame_buf[8..8 + size],
                        &mut plain_chunk_buf,
                    )?;
                    if st.active_file_id != Some(fid) {
                        st.cleanup_active_part();
                        st.active_file_id = Some(fid);
                        let entry = st
                            .expected_files
                            .iter()
                            .find(|e| e.0 == fid)
                            .cloned();
                        let (entry_size, entry_name) = match entry {
                            Some(e) => (e.1, e.2),
                            None => (0, String::new()),
                        };
                        st.active_declared = entry_size;
                        st.active_name = if entry_name.is_empty() {
                            format!("file-{}.bin", fid)
                        } else {
                            entry_name
                        };
                        st.active_written = 0;
                        if is_clipboard_file_name(&st.active_name) {
                            st.part.clip = Some(Vec::new());
                        } else {
                            st.active_final_path =
                                resolve_safe_destination(&dest_dir, &st.active_name);
                            if let Some(parent) = Path::new(&st.active_final_path).parent() {
                                fs::create_dir_all(parent)?;
                            }
                            st.part.part_path = format!("{}.part", st.active_final_path);
                            st.part.file = Some(File::create(&st.part.part_path)?);
                        }
                    }

                    if let Some(clip) = st.part.clip.as_mut() {
                        if clip.len() + content_len <= 4 * 1024 * 1024 {
                            clip.extend_from_slice(&plain_chunk_buf[..content_len]);
                        }
                    } else if let Some(file) = st.part.file.as_mut() {
                        file.write_all(&plain_chunk_buf[..content_len])?;
                    }
                    st.active_written += content_len as i64;
                    st.total_received += content_len as i64;

                    let emit = st
                        .last_progress_emit
                        .map(|t| t.elapsed().as_millis() >= 200)
                        .unwrap_or(true);
                    if emit {
                        st.last_progress_emit = Some(Instant::now());
                        let elapsed = st.sw_total.elapsed().as_secs_f64();
                        let speed_mbps =
                            st.total_received as f64 / 1_048_576.0 / elapsed.max(0.05);
                        inner.progress(StarRiverTransferProgress {
                            direction: "recv".to_string(),
                            peer_name: session.peer_name.clone(),
                            peer_ip: session.peer_ip.clone(),
                            current_file: st.active_name.clone(),
                            bytes_transferred: st.total_received,
                            total_bytes: std::cmp::max(session.total_bytes, st.total_received),
                            speed_mbps,
                            completed: false,
                            success: true,
                            status_message: format!("正在接收 {}", st.active_name),
                        });
                    }

                    let complete = st.active_declared > 0 && st.active_written >= st.active_declared;
                    if flags == 3 || complete {
                        let fin_id = st.active_file_id.unwrap_or(1);
                        if let Some(raw_text) = st.part.clip.take() {
                            let decoded = decode_clipboard_bytes(&raw_text);
                            if !decoded.trim().is_empty() {
                                st.clip_text = Some(decoded.clone());
                                (inner.on_clipboard_received)(decoded);
                            }
                            st.done_count += 1;
                        } else if st.part.file.is_some() {
                            if let Some(file) = st.part.file.as_mut() {
                                let _ = file.flush();
                            }
                            st.part.file.take();
                            let final_path = st.active_final_path.clone();
                            let target = if Path::new(&final_path).exists() {
                                ensure_unique_path(&final_path)
                            } else {
                                final_path
                            };
                            fs::rename(&st.part.part_path, &target)?;
                            st.part.part_path.clear();
                            st.saved.push(target);
                            st.done_count += 1;
                        }
                        st.done_ids.push(fin_id);
                        st.active_file_id = None;
                        st.active_name.clear();
                        st.active_declared = 0;

                        if (st.done_count - st.base_done)
                            >= std::cmp::max(1, st.expected_files.len() as i32)
                        {
                            st.materialize_empty_files(&dest_dir)?;
                            if let Some(sw) = st.sw_transfer {
                                st.transfer_elapsed_ms =
                                    std::cmp::max(1, sw.elapsed().as_millis() as i64);
                            }
                            let chan = file_chan.as_mut().unwrap();
                            finish_transaction(
                                &mut st,
                                chan,
                                cipher,
                                peer_kind,
                                &fkey,
                                session,
                                trans,
                                cancel,
                            )
                            .await?;
                        }
                    }
                } else if kind == 9 {
                    return Err(StarRiverError::operation_canceled("对端中止了传输"));
                } else if kind == 7 && st.done_sent {
                    let _ = dfile_open_control(
                        cipher,
                        &fkey,
                        (kind, flags, sess, trans),
                        &dfile_frame_buf[8..8 + size],
                    )?;
                    st.done_acked = true;
                }
            }
        }

        // 2. Poll Byte channel (handshake, previewOK, dfileRecvPercent)
        if byte_chan.is_some() {
            let eco_due = st.preview_acked
                && byte_key.is_some()
                && st
                    .last_eco_send
                    .map(|t| t.elapsed().as_millis() >= 1000)
                    .unwrap_or(true);
            if eco_due {
                st.last_eco_send = Some(Instant::now());
                let pct = st.total_received as f64 * 100.0
                    / std::cmp::max(1, session.total_bytes) as f64;
                let pct_text = format!("dfileRecvPercent#{:.6}", pct);
                if let Ok(plain) = tlv_encode(1, &tlv_encode(9, &ascii_bytes(&pct_text))?) {
                    if let Ok(env) = seal_encrypted_frame(
                        inner.identity.device_hash_bytes(),
                        &key,
                        &plain,
                        st.eco_byte_seq as u64,
                    ) {
                        let seq = st.eco_byte_seq;
                        st.eco_byte_seq = st.eco_byte_seq.wrapping_add(1);
                        if let Some(bk) = byte_key.as_ref() {
                            if let Ok(bf) = bytes_frame(bk, &env[FRAME_HEADER_SIZE..], seq) {
                                if let Some(chan) = byte_chan.as_mut() {
                                    let _ = chan.write_async(&bf, cancel).await;
                                }
                            }
                        }
                    }
                }
            }

            let byte_has_data = byte_chan.as_mut().unwrap().has_queued_or_socket_data();
            if drained > 0 && !byte_has_data {
                // only touch the byte channel when data is actually queued
            } else if byte_key.is_none() {
                let raw = {
                    let chan = byte_chan.as_mut().unwrap();
                    chan.try_read_frame_async(
                        if drained > 0 {
                            0
                        } else if byte_has_data {
                            2
                        } else {
                            0
                        },
                        cancel,
                    )
                    .await?
                };
                if let Some(raw) = raw {
                    progressed = true;
                    st.last_activity = Instant::now();
                    let wrapped = frame_encode(CHANNEL_MODULE, 0, 0, &raw, false)?;
                    let (hdr, plain) = parse_channel_frame(&wrapped, &key)?;
                    let txt_bytes = if !plain.is_empty() && plain[plain.len() - 1] == 0 {
                        &plain[..plain.len() - 1]
                    } else {
                        &plain[..]
                    };
                    let root: Value = serde_json::from_slice(txt_bytes)
                        .map_err(|e| StarRiverError::json(e.to_string()))?;
                    let code_ok = root.get("CODE").and_then(|v| v.as_i64()) == Some(1);
                    let bus_ok = root.get("BUS_NAME").and_then(|v| v.as_str())
                        == Some("IShareReceiverBytesSession");
                    if !code_ok || !bus_ok {
                        return Err(StarRiverError::invalid_data("不支持的 byte 通道请求"));
                    }
                    let sk_str = root
                        .get("SESSION_KEY")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            StarRiverError::invalid_operation(
                                "The given key was not present in the dictionary.",
                            )
                        })?;
                    byte_key = Some(base64_decode(sk_str)?);

                    let resp_json = if session.peer_apple {
                        format!(
                            "{{\"API_VERSION\":2,\"CODE\":1,\"DEVICE_ID\":\"\",\"MTU_SIZE\":4194304,\"PKG_NAME\":\"{}\",\"TRANS_CAPABILITY\":0}}\0",
                            PKG_NAME
                        )
                    } else {
                        format!(
                            "{{\"CODE\":1,\"API_VERSION\":2,\"MTU_SIZE\":1048576,\"DEVICE_ID\":\"{}\",\"PKG_NAME\":\"{}\",\"TRANS_CAPABILITY\":0,\"AUTH_STATE\":\"\"}}\0",
                            inner.identity.device_hash_sha256_hex(),
                            PKG_NAME
                        )
                    };
                    let ack_wire = seal_channel_frame(
                        &key,
                        (hdr.f0, 6, hdr.f2, hdr.f3 | 1, 0),
                        resp_json.as_bytes(),
                        0,
                    )?;
                    let chan = byte_chan.as_mut().unwrap();
                    chan.write_async(&ack_wire[FRAME_HEADER_SIZE..], cancel)
                        .await?;
                }
            } else {
                let bk = byte_key.as_ref().unwrap().clone();
                let res = {
                    let chan = byte_chan.as_mut().unwrap();
                    chan.try_read_bytes_frame_async(
                        &bk,
                        if drained > 0 {
                            0
                        } else if byte_has_data {
                            2
                        } else {
                            0
                        },
                        cancel,
                    )
                    .await
                };
                if let Ok(Some((_seq, plain))) = res {
                    progressed = true;
                    st.last_activity = Instant::now();
                    let mut handled_as_list = false;
                    let raw_env_res = frame_encode(ENVELOPE_MODULE, 0, 0, &plain, true);
                    if let Ok(raw_env) = raw_env_res {
                        if let Ok(dec) = open_encrypted_channel_frame(&raw_env, &key) {
                            if dec.len() >= 1000 {
                                if let Ok(tlvs) = tlv_list(&dec, 64) {
                                    if tlvs.len() == 1 && tlvs[0].0 == 8 && tlvs[0].1.len() > 500 {
                                        handled_as_list = true;
                                        st.preview_acked = true;
                                        let ok_body = tlv_encode(1, &tlv_encode(8, b"previewOK")?)?;
                                        let ok_frame = seal_encrypted_frame(
                                            inner.identity.device_hash_bytes(),
                                            &key,
                                            &ok_body,
                                            0,
                                        )?;
                                        let _ = control.write_async(&ok_frame, cancel).await;
                                    }
                                }
                            }
                        }
                    }
                    if !handled_as_list && !st.preview_acked {
                        let ok_body = tlv_encode(1, &tlv_encode(8, b"previewOK")?)?;
                        let ok_frame = seal_encrypted_frame(
                            inner.identity.device_hash_bytes(),
                            &key,
                            &ok_body,
                            0,
                        )?;
                        let bf = bytes_frame(&bk, &ok_frame[FRAME_HEADER_SIZE..], 0)?;
                        let chan = byte_chan.as_mut().unwrap();
                        chan.write_async(&bf, cancel).await?;
                        st.preview_acked = true;
                    }
                }
            }
        }

        if st.done_acked
            && !st.pending_more
            && !st.expected_files.is_empty()
            && (st.done_count - st.base_done) >= st.expected_files.len() as i32
        {
            break;
        }

        // 3. Poll Control channel
        let ctl_has_data = control.has_queued_or_socket_data();
        let ctl_frame = if drained == 0 || ctl_has_data {
            control
                .try_read_frame_async(
                    if drained > 0 {
                        0
                    } else if ctl_has_data {
                        2
                    } else {
                        0
                    },
                    cancel,
                )
                .await?
        } else {
            None
        };
        if ctl_frame.is_none() && control.is_eof {
            let done_now = !st.pending_more
                && !st.expected_files.is_empty()
                && (st.done_count - st.base_done) >= st.expected_files.len() as i32;
            if !done_now {
                return Err(StarRiverError::io("对端关闭了控制通道"));
            }
            break;
        }
        if let Some(ctl_frame) = ctl_frame {
            progressed = true;
            st.last_activity = Instant::now();
            let mod_ = u32::from_le_bytes(ctl_frame[4..8].try_into().unwrap());
            if mod_ == 9 {
                let body = open_encrypted_channel_frame(&ctl_frame, &key)?;
                for (tag, val) in tlv_list(&body, 64)? {
                    if tag == 4 {
                        let reply = build_tag5_reply(&local_ip)?;
                        let frame = seal_encrypted_frame(
                            inner.identity.device_hash_bytes(),
                            &key,
                            &reply,
                            0,
                        )?;
                        control.write_async(&frame, cancel).await?;
                    } else if tag == 10 && !st.tag10_replied {
                        st.tag10_replied = true;
                        let addr = tlv_get(&val, 1)?.unwrap_or_default();
                        let reply = tlv_encode(10, &tlv_encode(1, &addr)?)?;
                        let frame = seal_encrypted_frame(
                            inner.identity.device_hash_bytes(),
                            &key,
                            &reply,
                            0,
                        )?;
                        control.write_async(&frame, cancel).await?;
                        if !st.meta_sent && session.peer_apple {
                            st.meta_sent = true;
                            let mseq = rand_u64();
                            st.my_meta_seq = Some(mseq);
                            let info = build_meta_info_json(
                                &inner.display_name,
                                inner.identity.device_hash_sha256_hex(),
                                true,
                            );
                            let info_frame = seal_channel_frame(
                                &key,
                                (PEER_META_FRAME, 5, mseq, 0, 0),
                                info.as_bytes(),
                                0,
                            )?;
                            control.write_async(&info_frame, cancel).await?;
                            let ack_frame = seal_channel_frame(
                                &key,
                                (PEER_META_ACK_FRAME, 5, mseq, 0, 0),
                                PEER_META_ACK_BYTES,
                                0,
                            )?;
                            control.write_async(&ack_frame, cancel).await?;
                        }
                    } else if tag == 1 {
                        for (_, cmd_bytes) in tlv_list(&val, 64)? {
                            let cmd = ascii_string(&cmd_bytes);
                            if cmd == "senderCancel"
                                && byte_chan.is_some()
                                && byte_key.is_some()
                            {
                                let ack_p = tlv_encode(1, &tlv_encode(3, b"senderCancelACK")?)?;
                                if let Ok(env) = seal_encrypted_frame(
                                    inner.identity.device_hash_bytes(),
                                    &key,
                                    &ack_p,
                                    st.eco_byte_seq as u64,
                                ) {
                                    let seq = st.eco_byte_seq;
                                    st.eco_byte_seq = st.eco_byte_seq.wrapping_add(1);
                                    if let (Some(bk), Some(chan)) =
                                        (byte_key.as_ref(), byte_chan.as_mut())
                                    {
                                        if let Ok(bf) =
                                            bytes_frame(bk, &env[FRAME_HEADER_SIZE..], seq)
                                        {
                                            let _ = chan.write_async(&bf, cancel).await;
                                        }
                                    }
                                }
                            }
                            if cmd == "senderCancel"
                                || cmd == "receiverCancel"
                                || cmd == "user_reject"
                            {
                                return Err(StarRiverError::operation_canceled(
                                    "对方取消了本次传输",
                                ));
                            }
                        }
                    }
                }
                continue 'main;
            }

            if ctl_frame.len() == FRAME_HEADER_SIZE {
                continue 'main;
            }
            let parsed = match parse_channel_frame(&ctl_frame, &key) {
                Ok(p) => p,
                Err(_) => continue 'main,
            };
            let hdr = parsed.0;
            let plain = parsed.1;

            if hdr.f0 == PEER_META_FRAME {
                let repeated = st.peer_meta_seq == Some(hdr.f2);
                st.peer_meta_seq = Some(hdr.f2);
                if let Some(my_seq) = st.my_meta_seq {
                    if repeated {
                        let ack_frame = seal_channel_frame(
                            &key,
                            (PEER_META_ACK_FRAME, 5, my_seq, 0, 0),
                            PEER_META_ACK_BYTES,
                            0,
                        )?;
                        control.write_async(&ack_frame, cancel).await?;
                    }
                } else {
                    let mseq = rand_u64();
                    st.my_meta_seq = Some(mseq);
                    st.meta_sent = true;
                    let info = build_meta_info_json(
                        &inner.display_name,
                        inner.identity.device_hash_sha256_hex(),
                        true,
                    );
                    let info_frame = seal_channel_frame(
                        &key,
                        (PEER_META_FRAME, 5, mseq, 0, 0),
                        info.as_bytes(),
                        0,
                    )?;
                    control.write_async(&info_frame, cancel).await?;
                    let ack_frame = seal_channel_frame(
                        &key,
                        (PEER_META_ACK_FRAME, 5, mseq, 0, 0),
                        PEER_META_ACK_BYTES,
                        0,
                    )?;
                    control.write_async(&ack_frame, cancel).await?;
                }
                continue 'main;
            }
            if hdr.f0 == PEER_META_ACK_FRAME {
                continue 'main;
            }

            let jbytes = if !plain.is_empty() && plain[plain.len() - 1] == 0 {
                &plain[..plain.len() - 1]
            } else {
                &plain[..]
            };
            let root: Value = match serde_json::from_slice(jbytes) {
                Ok(v) => v,
                Err(_) => continue 'main,
            };

            if hdr.f0 == CHANNEL_BYTES && hdr.f1 == 16 && hdr.f3 == 0 {
                let code = root
                    .get("CODE")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(i64::MIN);
                if code == 3 {
                    let listener =
                        bind_tcp_listener(local_ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED), 0)?;
                    let bport = listener
                        .local_addr()
                        .map_err(|e| StarRiverError::io(e.to_string()))?
                        .port();
                    byte_listener = Some(listener);
                    let p2p_reply = format!(
                        "{{\"CODE\":3,\"P2P_IP\":\"{}\",\"P2P_PORT\":{},\"PROTOCOL_TYPE\":4}}\0",
                        local_ip, bport
                    );
                    let frame = seal_channel_frame(
                        &key,
                        (hdr.f0, 16, hdr.f2, 1, 0),
                        p2p_reply.as_bytes(),
                        0,
                    )?;
                    control.write_async(&frame, cancel).await?;
                }
            } else if hdr.f0 == CHANNEL_BYTES && hdr.f1 == 17 && hdr.f3 == 0 {
                let code = root
                    .get("CODE")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(i64::MIN);
                if code == 1538 {
                    if file_chan.is_some() || file_listener.is_some() {
                        let peer_ch = root
                            .get("MY_CHANNEL_ID")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let rep = format!(
                            "{{\"MY_CHANNEL_ID\":1,\"PEER_CHANNEL_ID\":{},\"P2P_PORT\":{},\"MY_IP\":\"{}\",\"CODE\":1538,\"STREAM_TYPE\":255,\"PKG_NAME\":\"{}\",\"BUSINESS_TYPE\":3,\"API_VERSION\":0,\"TRANS_CAPABILITY\":0,\"UDP_CHANNEL_CAPABILITY\":0}}\0",
                            peer_ch, file_port, local_ip, PKG_NAME
                        );
                        let frame = seal_channel_frame(
                            &key,
                            (hdr.f0, 17, hdr.f2, 1, 0),
                            rep.as_bytes(),
                            0,
                        )?;
                        control.write_async(&frame, cancel).await?;
                    } else {
                        let sk = root
                            .get("SESSION_KEY")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                StarRiverError::invalid_operation(
                                    "The given key was not present in the dictionary.",
                                )
                            })?;
                        file_key = Some(base64_decode(sk)?);
                        let listener = bind_tcp_listener(
                            local_ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED),
                            0,
                        )?;
                        file_port = listener
                            .local_addr()
                            .map_err(|e| StarRiverError::io(e.to_string()))?
                            .port();
                        file_listener = Some(listener);
                        let rep = format!(
                            "{{\"MY_CHANNEL_ID\":1,\"P2P_PORT\":{},\"MY_IP\":\"{}\",\"CODE\":1538,\"STREAM_TYPE\":255,\"PKG_NAME\":\"{}\",\"BUSINESS_TYPE\":3,\"API_VERSION\":0,\"TRANS_CAPABILITY\":0,\"UDP_CHANNEL_CAPABILITY\":0}}\0",
                            file_port, local_ip, PKG_NAME
                        );
                        let frame = seal_channel_frame(
                            &key,
                            (hdr.f0, 17, hdr.f2, 1, 0),
                            rep.as_bytes(),
                            0,
                        )?;
                        control.write_async(&frame, cancel).await?;
                    }
                }
            }
        }

        if !st.pending_more
            && st.done_count > 0
            && (st.done_count - st.base_done)
                >= std::cmp::max(1, st.expected_files.len() as i32)
            && st.active_file_id.is_none()
        {
            if st.done_acked
                || st
                    .done_at
                    .map(|t| t.elapsed().as_millis() >= 600)
                    .unwrap_or(true)
            {
                break;
            }
        }

        if !progressed {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    if st.done_count == 0 {
        return Err(StarRiverError::invalid_operation("未接收到任何文件"));
    }

    let close_drain = if st.done_acked { 20 } else { 400 };
    if let Some(chan) = file_chan.as_mut() {
        chan.graceful_close(close_drain).await;
    }
    if let Some(chan) = byte_chan.as_mut() {
        chan.graceful_close(20).await;
    }
    control.graceful_close(20).await;

    Ok(StarRiverReceiveResult {
        saved_files: st.saved.clone(),
        total_bytes: st.total_received,
        clipboard_text: st.clip_text.clone(),
        elapsed_ms: std::cmp::max(1, st.sw_total.elapsed().as_millis() as i64),
        transfer_ms: st.transfer_elapsed_ms,
        cipher: cipher.to_string(),
    })
}

// =========================================================================
// PC -> PHONE SEND
// =========================================================================

#[derive(Clone)]
struct OutgoingItem {
    id: u16,
    name: String,
    rel_path: String,
    full_path: String,
    size: i64,
}

struct TaskGuard {
    handles: Vec<JoinHandle<()>>,
}

impl TaskGuard {
    fn new() -> Self {
        Self {
            handles: Vec::new(),
        }
    }
    fn push(&mut self, h: JoinHandle<()>) {
        self.handles.push(h);
    }
    fn abort_all(&mut self) {
        for h in self.handles.drain(..) {
            h.abort();
        }
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.abort_all();
    }
}

async fn send_files_impl(
    inner: Arc<EngineInner>,
    peer_ip: &str,
    peer_port: i32,
    peer_name: &str,
    paths: &[String],
    ct: &CancellationToken,
) -> Result<StarRiverSendResult, StarRiverError> {
    let (mut files, top_dirs) = collect_outgoing_files(paths);
    if files.is_empty() {
        return Err(StarRiverError::invalid_operation("没有可发送的文件"));
    }
    let total_bytes: i64 = files.iter().map(|f| f.size).sum();
    let names: Vec<String> = files.iter().map(|f| f.name.clone()).collect();

    inner.log(format!(
        "[5684发送] 连接 {} ({}:{})，{} 个文件 ({})",
        peer_name,
        peer_ip,
        peer_port,
        files.len(),
        format_bytes(total_bytes)
    ));
    inner.progress(StarRiverTransferProgress {
        direction: "send".to_string(),
        peer_name: peer_name.to_string(),
        peer_ip: peer_ip.to_string(),
        current_file: files[0].name.clone(),
        bytes_transferred: 0,
        total_bytes,
        speed_mbps: 0.0,
        completed: false,
        success: true,
        status_message: format!("正在连接 {}...", peer_name),
    });

    let control = Arc::new(AsyncMutex::new(
        BufferedTcpChannel::connect_async(peer_ip, peer_port, 8000, ct).await?,
    ));
    let local_ip = control.lock().await.local_ip.clone();

    // 1. Opening Payload (CODE=4)
    let open_json = format!(
        "{{\"CODE\":4,\"DEVICE_ID\":\"{}\",\"PEER_NETWORK_ID\":\"{}\",\"PKG_NAME\":\"{}\",\"SRC_BUS_NAME\":\"{}\",\"DST_BUS_NAME\":\"{}\",\"REQ_ID\":\"0\",\"API_VERSION\":2,\"MTU_SIZE\":39968,\"ROUTE_TYPE\":2}}\0",
        inner.identity.identity_v2(),
        inner.identity.identity_v2(),
        PKG_NAME,
        AUTH_BUS_NAME,
        AUTH_BUS_NAME
    );
    {
        let mut c = control.lock().await;
        c.write_async(
            &frame_encode(8, 1, 0, open_json.as_bytes(), false)?,
            ct,
        )
        .await?;
    }

    let open_ack = control.lock().await.read_frame_async(10000, ct).await?;
    let ack_hdr = frame_decode(&open_ack)?;
    if ack_hdr.module != 8 || ack_hdr.flags != 1 {
        return Err(StarRiverError::invalid_operation(
            "对方拒绝建立认证通道（可能正忙）",
        ));
    }
    let ack_text = String::from_utf8_lossy(&open_ack[FRAME_HEADER_SIZE..])
        .trim_end_matches('\0')
        .to_string();
    let mut peer_route_type = 0i32;
    if let Ok(ack_doc) = serde_json::from_str::<Value>(&ack_text) {
        if let Some(rt) = ack_doc.get("ROUTE_TYPE") {
            if let Some(v) = rt.as_i64() {
                peer_route_type = v as i32;
            }
        }
    }
    let is_apple = peer_route_type == 2;
    let peer_kind = if is_apple {
        StarRiverPeerKind::Apple
    } else {
        StarRiverPeerKind::Harmony
    };

    // 2. Capability Frame
    let cap_fields = if is_apple {
        concat_bytes(&[
            tlv_encode(1, &[])?,
            tlv_encode(5, b"TRUE")?,
            tlv_encode(6, b"ENABLE")?,
        ])?
    } else {
        concat_bytes(&[
            tlv_encode(1, b"1")?,
            tlv_encode(2, b"1.0.0")?,
            tlv_encode(3, b"10.0")?,
            tlv_encode(4, b"AMD64")?,
        ])?
    };
    {
        let frame = seal_handshake_envelope(
            inner.identity.device_hash_bytes(),
            &tlv_encode(2, &cap_fields)?,
            2,
        )?;
        control.lock().await.write_async(&frame, ct).await?;
    }

    let mut cap_resp = control.lock().await.read_frame_async(12000, ct).await?;
    let cap_is_probe = envelope_mode(&cap_resp) == Some(2);
    if !cap_is_probe {
        let env = open_envelope_with_meta(&cap_resp)?;
        let ctlvs = tlv_list(&env.body, 64)?;
        let has_tag3 = ctlvs.iter().any(|x| x.0 == 3);
        let is_next_recv = ctlvs
            .iter()
            .any(|x| x.0 == 1 && ascii_string(&x.1).contains("next_recv"));
        if env.mode != 0 || (!has_tag3 && !is_next_recv) {
            return Err(StarRiverError::invalid_operation("对方未回应能力协商"));
        }
        if is_next_recv {
            let p_sw = Instant::now();
            let mut got_probe = false;
            while p_sw.elapsed().as_millis() < 8000 {
                let pf = control.lock().await.try_read_frame_async(200, ct).await?;
                if let Some(pf) = pf {
                    if envelope_mode(&pf) == Some(2) {
                        cap_resp = pf;
                        got_probe = true;
                        break;
                    }
                }
            }
            if !got_probe {
                return Err(StarRiverError::invalid_operation(
                    "对方正忙，请稍后重试",
                ));
            }
        }
    }

    // 3. Public Key Exchange
    let pub_frame = seal_handshake_envelope(
        inner.identity.device_hash_bytes(),
        &tlv_encode(6, &tlv_encode(1, inner.identity.public_der())?)?,
        3,
    )?;
    control.lock().await.write_async(&pub_frame, ct).await?;
    let peer_pub_resp = loop {
        let f = control.lock().await.read_frame_async(15000, ct).await?;
        if envelope_mode(&f) == Some(2) {
            continue;
        }
        break f;
    };
    let pub_env = open_envelope_with_meta(&peer_pub_resp)?;
    if pub_env.mode != 0 {
        return Err(StarRiverError::invalid_data("Bad peer pubkey envelope"));
    }
    let peer_der = require_tlv(&require_tlv(&pub_env.body, 6)?, 2)?;
    let peer_rsa = RsaPublicKey::from_public_key_der(&peer_der)
        .map_err(|e| StarRiverError::cryptographic(e.to_string()))?;

    // 4. RSA-OAEP Challenge (dynamic MGF1-SHA1 vs SHA-256)
    let mgf_sha1 = !is_apple && parse_secure_version(&cap_resp) == 1;
    let nonce16 = random_bytes(16);
    let chal_key32 = random_bytes(32);
    let chal48 = concat_bytes(&[nonce16.clone(), chal_key32.clone()])?;
    let chal_plain = tlv_encode(6, &tlv_encode(3, &chal48)?)?;
    let chal_ct = rsa_oaep_encrypt(&peer_rsa, &chal_plain, mgf_sha1)?;
    let chal_frame = seal_rsa_envelope(inner.identity.device_hash_bytes(), &chal_ct, 4)?;
    control.lock().await.write_async(&chal_frame, ct).await?;

    let chal_resp = control.lock().await.read_frame_async(10000, ct).await?;
    let resp_env = open_envelope_with_meta(&chal_resp)?;
    if resp_env.mode != 3 {
        return Err(StarRiverError::invalid_data("期望 RSA 挑战回应"));
    }
    let chal_resp_dec = rsa_oaep_decrypt(inner.identity.rsa(), &resp_env.body, mgf_sha1)?;
    let enc_session = require_tlv(&require_tlv(&chal_resp_dec, 6)?, 4)?;
    let session_key = aes256_gcm_decrypt16(&chal_key32, &nonce16, &enc_session)?;
    if session_key.len() != 32 {
        return Err(StarRiverError::invalid_data("会话密钥长度异常"));
    }
    inner.log(format!(
        "[5684发送-S4] 握手完成 routeType={} isApple={} mgfSha1={}",
        peer_route_type,
        cs_bool(is_apple),
        cs_bool(mgf_sha1)
    ));

    // 5. Send Tag 7 Offer
    let offer_tlv = build_offer_tlv(&names, total_bytes, &inner.display_name, is_apple, top_dirs)?;
    let offer_frame = seal_encrypted_frame(
        inner.identity.device_hash_bytes(),
        &session_key,
        &offer_tlv,
        5,
    )?;
    control.lock().await.write_async(&offer_frame, ct).await?;
    inner.log(format!(
        "[5684发送-S5] Offer 已发 ({} files, {}B)",
        files.len(),
        total_bytes
    ));
    inner.progress(StarRiverTransferProgress {
        direction: "send".to_string(),
        peer_name: peer_name.to_string(),
        peer_ip: peer_ip.to_string(),
        current_file: files[0].name.clone(),
        bytes_transferred: 0,
        total_bytes,
        speed_mbps: 0.0,
        completed: false,
        success: true,
        status_message: format!("等待 {} 接受...", peer_name),
    });

    // 6. Wait for user_confirm & negotiate byte + file channels
    let mut seq: u64 = 6;
    let mut exchange_sent = false;
    let mut meta_sent = false;
    let mut preview_sent_early = false;
    let mut code3_sent = false;
    let mut file_req_sent = false;
    let mut byte_chan: Option<Arc<AsyncMutex<BufferedTcpChannel>>> = None;
    let mut byte_key: Option<Vec<u8>> = None;
    let mut file_key: Option<Vec<u8>> = None;
    let mut dummy_p2p_listener: Option<Arc<TcpListener>> = None;
    let mut dummy_guard = TaskGuard::new();

    let wait_sw = Instant::now();
    while wait_sw.elapsed().as_millis() < 120_000 && !ct.is_cancelled() {
        let wf = control.lock().await.try_read_frame_async(200, ct).await?;
        let Some(wf) = wf else {
            if control.lock().await.is_eof {
                return Err(StarRiverError::io("对端关闭了连接"));
            }
            continue;
        };
        let mod_ = u32::from_le_bytes(wf[4..8].try_into().unwrap());
        if mod_ == 9 {
            let body = match open_encrypted_channel_frame(&wf, &session_key) {
                Ok(b) => b,
                Err(ex) => {
                    inner.log(format!("[5684发送-RX9-ERR] len={}: {}", wf.len(), ex));
                    continue;
                }
            };
            let tlvs9 = tlv_list(&body, 64)?;
            let tags: Vec<String> = tlvs9.iter().map(|x| x.0.to_string()).collect();
            inner.log(format!("[5684发送-RX9] tags=[{}]", tags.join(",")));
            for (tag, val) in tlvs9 {
                if tag == 1 {
                    for (_, cmd_bytes) in tlv_list(&val, 64)? {
                        let cmd = ascii_string(&cmd_bytes);
                        if cmd == "user_reject" || cmd == "receiverCancel" {
                            return Err(StarRiverError::operation_canceled(
                                "对方拒绝了本次分享",
                            ));
                        }
                        if cmd == "user_confirm" {
                            inner.log("[5684发送-S6] 对方已点击接收 (user_confirm)");
                            inner.progress(StarRiverTransferProgress {
                                direction: "send".to_string(),
                                peer_name: peer_name.to_string(),
                                peer_ip: peer_ip.to_string(),
                                current_file: files[0].name.clone(),
                                bytes_transferred: 0,
                                total_bytes,
                                speed_mbps: 0.0,
                                completed: false,
                                success: true,
                                status_message: "正在发送...".to_string(),
                            });
                            if !exchange_sent {
                                let tag4 = build_tag4_offer(&local_ip)?;
                                let f1 = seal_encrypted_frame(
                                    inner.identity.device_hash_bytes(),
                                    &session_key,
                                    &tag4,
                                    seq,
                                )?;
                                seq += 1;
                                control.lock().await.write_async(&f1, ct).await?;
                                let tag10 = build_tag10_addr(&local_ip)?;
                                let f2 = seal_encrypted_frame(
                                    inner.identity.device_hash_bytes(),
                                    &session_key,
                                    &tag10,
                                    seq,
                                )?;
                                seq += 1;
                                control.lock().await.write_async(&f2, ct).await?;
                                exchange_sent = true;
                            }
                            if is_apple && !meta_sent {
                                send_meta_async(
                                    &control,
                                    &session_key,
                                    &inner.display_name,
                                    inner.identity.node_id(),
                                    peer_kind,
                                    None,
                                    &mut seq,
                                    ct,
                                )
                                .await?;
                                meta_sent = true;
                            }
                        }
                    }
                } else if tag == 4 {
                    let reply = build_tag5_reply(&local_ip)?;
                    let frame = seal_encrypted_frame(
                        inner.identity.device_hash_bytes(),
                        &session_key,
                        &reply,
                        seq,
                    )?;
                    seq += 1;
                    control.lock().await.write_async(&frame, ct).await?;
                } else if tag == 10 {
                    let addr = build_tag10_addr(&local_ip)?;
                    let frame = seal_encrypted_frame(
                        inner.identity.device_hash_bytes(),
                        &session_key,
                        &addr,
                        seq,
                    )?;
                    seq += 1;
                    control.lock().await.write_async(&frame, ct).await?;
                }
            }
            continue;
        }

        let parsed = match parse_channel_frame(&wf, &session_key) {
            Ok(p) => p,
            Err(ex) => {
                if mod_ == 21 && wf.len() >= FRAME_HEADER_SIZE + 29 {
                    let fallback = aes256_gcm_decrypt12(
                        &session_key,
                        &wf[FRAME_HEADER_SIZE..FRAME_HEADER_SIZE + 12],
                        &wf[FRAME_HEADER_SIZE + 12..],
                        &[],
                    );
                    match fallback {
                        Ok(p_fallback) => {
                            inner.log(format!(
                                "[5684发送-RX21-HDRLESS] 解密无内层头帧 len={}",
                                p_fallback.len()
                            ));
                            (
                                ChannelHeader {
                                    f0: CHANNEL_BYTES,
                                    f1: 16,
                                    f2: 0,
                                    f3: 1,
                                    f4: p_fallback.len() as u32,
                                },
                                p_fallback,
                            )
                        }
                        Err(_) => {
                            inner.log(format!(
                                "[5684发送-RX21-ERR] mod={} len={}: {}",
                                mod_,
                                wf.len(),
                                ex
                            ));
                            continue;
                        }
                    }
                } else {
                    inner.log(format!(
                        "[5684发送-RX21-ERR] mod={} len={}: {}",
                        mod_,
                        wf.len(),
                        ex
                    ));
                    continue;
                }
            }
        };
        let hdr = parsed.0;
        let plain = parsed.1;
        let preview_len = std::cmp::min(120, plain.len());
        let p_preview = String::from_utf8_lossy(&plain[..preview_len])
            .replace('\0', " ");
        inner.log(format!(
            "[5684发送-RX21] hdr=(0x{:08X},{},{},0x{:X}) plain={}",
            hdr.f0, hdr.f1, hdr.f2, hdr.f3, p_preview
        ));

        if hdr.f0 == PEER_META_FRAME {
            if !is_apple || !meta_sent {
                send_meta_async(
                    &control,
                    &session_key,
                    &inner.display_name,
                    inner.identity.node_id(),
                    peer_kind,
                    Some(hdr),
                    &mut seq,
                    ct,
                )
                .await?;
                meta_sent = true;
                inner.log("[5684发送-S6b] 已回复 META_INFO + META_ACK");
            }
            continue;
        }
        if hdr.f0 == PEER_META_ACK_FRAME && !code3_sent {
            let listener =
                bind_tcp_listener(local_ip.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED), 0)?;
            let dummy_port = listener
                .local_addr()
                .map_err(|e| StarRiverError::io(e.to_string()))?
                .port();
            let listener = Arc::new(listener);
            dummy_p2p_listener = Some(listener.clone());
            let dummy_copy = listener.clone();
            let ct_dummy = ct.clone();
            let handle = tokio::spawn(async move {
                while !ct_dummy.is_cancelled() {
                    match dummy_copy.accept().await {
                        Ok((c, _)) => drop(c),
                        Err(_) => break,
                    }
                }
            });
            dummy_guard.push(handle);
            let c3 = format!(
                "{{\"CODE\":3,\"P2P_IP\":\"{}\",\"P2P_PORT\":{},\"PROTOCOL_TYPE\":4}}\0",
                local_ip, dummy_port
            );
            let frame = seal_channel_frame(
                &session_key,
                (CHANNEL_BYTES, 16, rand_u64(), 0, 0),
                c3.as_bytes(),
                seq,
            )?;
            seq += 1;
            control.lock().await.write_async(&frame, ct).await?;
            code3_sent = true;
            inner.log(format!(
                "[5684发送-S6c] 已发 CODE=3 (P2P={}:{})",
                local_ip, dummy_port
            ));
            continue;
        }

        let jbytes = if !plain.is_empty() && plain[plain.len() - 1] == 0 {
            &plain[..plain.len() - 1]
        } else {
            &plain[..]
        };
        let root: Value = match serde_json::from_slice(jbytes) {
            Ok(v) => v,
            Err(ex) => {
                inner.log(format!("[5684发送-JSON-ERR] {}", ex));
                continue;
            }
        };

        if hdr.f0 == CHANNEL_BYTES && hdr.f1 == 16 && hdr.f3 == 1 {
            let bip = root
                .get("P2P_IP")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let bport = root
                .get("P2P_PORT")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            inner.log(format!("[5684发送-S6d] 连接预览通道 {}:{}", bip, bport));
            let chan = BufferedTcpChannel::connect_async(&bip, bport, 8000, ct).await?;
            let chan = Arc::new(AsyncMutex::new(chan));
            let bk = random_bytes(32);
            byte_key = Some(bk.clone());
            let bhs = build_byte_handshake(
                &session_key,
                inner.identity.identity_v2(),
                inner.identity.node_id(),
                &bk,
                peer_kind,
            )?;
            chan.lock().await.write_async(&bhs, ct).await?;
            let raw_ack = chan.lock().await.read_frame_async(8000, ct).await?;
            let wrapped_ack = frame_encode(CHANNEL_MODULE, 0, 0, &raw_ack, false)?;
            let (bhdr, _) = parse_channel_frame(&wrapped_ack, &session_key)?;
            if bhdr.f1 != 6 {
                return Err(StarRiverError::invalid_operation("byte 通道握手被拒绝"));
            }
            inner.log(format!(
                "[5684发送-S6e] 预览通道握手成功 (flags=0x{:X})，发送 CODE=1538",
                bhdr.f3
            ));
            byte_chan = Some(chan.clone());

            if is_apple && !preview_sent_early {
                let pv_body = build_preview_payload(&files)?;
                let pv_inner = encrypted_envelope(
                    inner.identity.device_hash_bytes(),
                    &session_key,
                    &pv_body,
                )?;
                let bf = bytes_frame(&bk, &pv_inner, 0)?;
                chan.lock().await.write_async(&bf, ct).await?;
                preview_sent_early = true;
            }

            let fk = random_bytes(32);
            file_key = Some(fk.clone());
            let f_req = build_file_channel_request(
                &local_ip,
                inner.identity.identity_v2(),
                inner.identity.node_id(),
                &fk,
                peer_kind,
            );
            let frame = seal_channel_frame(
                &session_key,
                (CHANNEL_BYTES, 17, rand_u64(), 0, 0),
                &f_req,
                seq,
            )?;
            seq += 1;
            control.lock().await.write_async(&frame, ct).await?;
            file_req_sent = true;
            continue;
        }

        if hdr.f0 == CHANNEL_BYTES && hdr.f1 == 17 && hdr.f3 == 1 && file_req_sent {
            let fip = root
                .get("MY_IP")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let fport = root
                .get("P2P_PORT")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;
            inner.log(format!("[5684发送-S7] 连接文件通道 {}:{}", fip, fport));
            let mut file_chan =
                BufferedTcpChannel::connect_async(&fip, fport, 8000, ct).await?;

            let chunk_size = DFILE_MAX_CONTENT;
            let frame_size =
                std::cmp::min(u16::MAX as usize, chunk_size + DFRAME_OVERHEAD) as u16;
            file_chan
                .write_async(&build_sender_settings(peer_kind, frame_size), ct)
                .await?;

            let set_resp = file_chan.try_read_dfile_async(10000, ct).await?;
            let Some(set_resp) = set_resp else {
                return Err(StarRiverError::timeout("对端未回应 DFile settings"));
            };
            let shdr = parse_dfile_header(&set_resp)?;
            if shdr.kind != 8 {
                return Err(StarRiverError::invalid_data(format!(
                    "DFile settings 异常 kind={}",
                    shdr.kind
                )));
            }
            let spl = &set_resp[8..8 + shdr.size];
            let peer_caps = settings_cipher_caps(spl);
            let (cipher, negotiated_kind) = negotiate_cipher(peer_caps, peer_kind, spl);
            let enc_hdr = if spl.len() >= 92 {
                spl[91] as i32
            } else {
                -1
            };
            inner.log(format!(
                "[5684发送-S8] DFile settings len={} encHdr={} caps=0x{:X} -> cipher={} kind={}",
                spl.len(),
                enc_hdr,
                peer_caps.unwrap_or(0),
                cipher,
                negotiated_kind
            ));

            // Background control watch
            let watch_cancel = CancellationToken::new();
            let preview_ok_flag = Arc::new(AtomicBool::new(false));
            let peer_done_100 = Arc::new(AtomicBool::new(false));
            let peer_closed_flag = Arc::new(AtomicBool::new(false));
            let peer_cancelled = Arc::new(AtomicBool::new(false));
            let mut ctl_seq = seq;
            let mut watchers = TaskGuard::new();

            let control_watch = {
                let control = control.clone();
                let session_key = session_key.clone();
                let identity = inner.identity.clone();
                let display_name = inner.display_name.clone();
                let local_ip = local_ip.clone();
                let watch_cancel = watch_cancel.clone();
                let ct_outer = ct.clone();
                let preview_ok_flag = preview_ok_flag.clone();
                let peer_closed_flag = peer_closed_flag.clone();
                let peer_cancelled = peer_cancelled.clone();
                let inner_log = inner.clone();
                tokio::spawn(async move {
                    while !watch_cancel.is_cancelled() && !ct_outer.is_cancelled() {
                        let cf = {
                            let mut c = control.lock().await;
                            c.try_read_frame_async(100, &watch_cancel).await
                        };
                        let cf = match cf {
                            Ok(v) => v,
                            Err(_) => {
                                peer_closed_flag.store(true, Ordering::SeqCst);
                                break;
                            }
                        };
                        let Some(cf) = cf else {
                            if control.lock().await.is_eof {
                                peer_closed_flag.store(true, Ordering::SeqCst);
                                break;
                            }
                            continue;
                        };
                        let cmod = u32::from_le_bytes(cf[4..8].try_into().unwrap());
                        if cmod == 0x15 {
                            if cf.len() >= 28
                                && u32::from_le_bytes(cf[24..28].try_into().unwrap())
                                    == CHANNEL_BYTES
                            {
                                let s = ctl_seq;
                                ctl_seq += 1;
                                let ack =
                                    frame_encode(0x15, s, 0, &[], false).unwrap_or_default();
                                let _ = control.lock().await.write_async(&ack, &watch_cancel).await;
                            }
                            continue;
                        }
                        if cmod != 9 {
                            continue;
                        }
                        let handled: Result<(), StarRiverError> = async {
                            let cb = open_encrypted_channel_frame(&cf, &session_key)?;
                            for (t, v) in tlv_list(&cb, 64)? {
                                if t == 4 {
                                    let reply = build_tag5_reply(&local_ip)?;
                                    let s = ctl_seq;
                                    ctl_seq += 1;
                                    let frame = seal_encrypted_frame(
                                        identity.device_hash_bytes(),
                                        &session_key,
                                        &reply,
                                        s,
                                    )?;
                                    control
                                        .lock()
                                        .await
                                        .write_async(&frame, &watch_cancel)
                                        .await?;
                                } else if t == 10 {
                                    let addr = build_tag10_addr(&local_ip)?;
                                    let s = ctl_seq;
                                    ctl_seq += 1;
                                    let frame = seal_encrypted_frame(
                                        identity.device_hash_bytes(),
                                        &session_key,
                                        &addr,
                                        s,
                                    )?;
                                    control
                                        .lock()
                                        .await
                                        .write_async(&frame, &watch_cancel)
                                        .await?;
                                } else if t == 1 {
                                    for (_, cv) in tlv_list(&v, 64)? {
                                        let cs = ascii_string(&cv);
                                        if cs == "previewOK" {
                                            preview_ok_flag.store(true, Ordering::SeqCst);
                                        } else if cs == "user_reject"
                                            || cs == "receiverCancel"
                                            || cs == "senderCancel"
                                        {
                                            peer_cancelled.store(true, Ordering::SeqCst);
                                            watch_cancel.cancel();
                                        }
                                    }
                                }
                            }
                            Ok(())
                        }
                        .await;
                        let _ = handled;
                    }
                    let _ = display_name;
                    let _ = inner_log;
                })
            };
            watchers.push(control_watch);

            // Preview exchange on byte channel
            let byte_chan_arc = byte_chan.as_ref().unwrap().clone();
            let bk = byte_key.as_ref().unwrap().clone();
            if !preview_sent_early {
                let pv_body = build_preview_payload(&files)?;
                let pv_inner = encrypted_envelope(
                    inner.identity.device_hash_bytes(),
                    &session_key,
                    &pv_body,
                )?;
                let bf = bytes_frame(&bk, &pv_inner, 0)?;
                byte_chan_arc.lock().await.write_async(&bf, ct).await?;
            }
            wait_for_preview_ok_with_flag(
                &byte_chan_arc,
                &bk,
                &session_key,
                &preview_ok_flag,
                if is_apple { 1000 } else { 12000 },
                &watch_cancel,
            )
            .await;
            inner.log(format!(
                "[5684发送-S9] 预览已确认，开始 DFile 传输 ({})",
                cipher
            ));

            // Background byte watch
            let byte_watch = {
                let byte_chan_arc = byte_chan_arc.clone();
                let bk = bk.clone();
                let session_key = session_key.clone();
                let watch_cancel = watch_cancel.clone();
                let ct_outer = ct.clone();
                let peer_done_100 = peer_done_100.clone();
                let inner_log = inner.clone();
                tokio::spawn(async move {
                    while !watch_cancel.is_cancelled() && !ct_outer.is_cancelled() {
                        let bf = {
                            let mut c = byte_chan_arc.lock().await;
                            c.try_read_bytes_frame_async(&bk, 150, &watch_cancel).await
                        };
                        let bf = match bf {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        let Some((_seq, plain)) = bf else {
                            if byte_chan_arc.lock().await.is_eof {
                                break;
                            }
                            continue;
                        };
                        let processed: Result<(), StarRiverError> = (|| {
                            let raw = frame_encode(ENVELOPE_MODULE, 0, 0, &plain, true)?;
                            let body = open_encrypted_channel_frame(&raw, &session_key)?;
                            for (t, v) in tlv_list(&body, 64)? {
                                if t != 1 {
                                    continue;
                                }
                                for (ft, fv) in tlv_list(&v, 64)? {
                                    let s = String::from_utf8_lossy(&fv).into_owned();
                                    if ft == 9 {
                                        let rest = if let Some(r) =
                                            s.strip_prefix("dfileRecvPercent#")
                                        {
                                            Some(r.to_string())
                                        } else {
                                            s.strip_prefix("fileRecvPercent#").map(|r| r.to_string())
                                        };
                                        if let Some(rest) = rest {
                                            if let Ok(pct) = rest.trim().parse::<f64>() {
                                                if pct >= 100.0 {
                                                    peer_done_100
                                                        .store(true, Ordering::SeqCst);
                                                }
                                            }
                                        }
                                    } else if ft == 10 {
                                        inner_log.log(format!(
                                            "[5684发送-对端报错] {}",
                                            s
                                        ));
                                    }
                                }
                            }
                            Ok(())
                        })();
                        let _ = processed;
                    }
                })
            };
            watchers.push(byte_watch);

            // Stream files in batches of up to 100
            let mut total_sent: i64 = 0;
            let send_sw = Instant::now();
            let mut batch_error: Option<StarRiverError> = None;
            let mut trans_no: u16 = 0;
            let mut offset = 0usize;
            while offset < files.len() {
                if trans_no > 0 {
                    if let Err(e) = sleep_with_cancel(400, &watch_cancel).await {
                        batch_error = Some(e);
                        break;
                    }
                }
                trans_no += 1;
                let batch_end = std::cmp::min(offset + 100, files.len());
                let mut batch: Vec<OutgoingItem> = files[offset..batch_end].to_vec();
                for (i, item) in batch.iter_mut().enumerate() {
                    item.id = (i + 1) as u16;
                }
                match send_dfile_batch_async(
                    &mut file_chan,
                    file_key.as_ref().unwrap(),
                    cipher,
                    negotiated_kind,
                    trans_no,
                    &batch,
                    peer_name,
                    peer_ip,
                    total_sent,
                    total_bytes,
                    send_sw,
                    &watch_cancel,
                    &inner,
                )
                .await
                {
                    Ok(written) => total_sent += written,
                    Err(e) => {
                        batch_error = Some(e);
                        break;
                    }
                }
                offset += 100;
            }
            watchers.abort_all();
            watch_cancel.cancel();
            if let Some(e) = batch_error {
                return Err(e);
            }
            if peer_cancelled.load(Ordering::SeqCst) {
                return Err(StarRiverError::operation_canceled("对方取消了接收"));
            }

            file_chan.graceful_close(1000).await;
            let wait_ms = if is_apple { 1500 } else { 8000 };
            let wait_sw2 = Instant::now();
            while !peer_done_100.load(Ordering::SeqCst)
                && !peer_closed_flag.load(Ordering::SeqCst)
                && wait_sw2.elapsed().as_millis() < wait_ms
                && !ct.is_cancelled()
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            if let Some(chan) = byte_chan.as_ref() {
                chan.lock().await.graceful_close(200).await;
            }
            control.lock().await.graceful_close(300).await;

            let done_msg = format!(
                "已发送 {} 个文件 ({}) -> {}",
                files.len(),
                format_bytes(total_sent),
                peer_name
            );
            inner.log(format!("[5684发送-S10] {}", done_msg));
            let elapsed = send_sw.elapsed().as_secs_f64();
            let speed = total_sent as f64 / 1_048_576.0 / elapsed.max(0.05);
            inner.progress(StarRiverTransferProgress {
                direction: "send".to_string(),
                peer_name: peer_name.to_string(),
                peer_ip: peer_ip.to_string(),
                current_file: files.last().map(|f| f.name.clone()).unwrap_or_default(),
                bytes_transferred: total_sent,
                total_bytes,
                speed_mbps: speed,
                completed: true,
                success: true,
                status_message: done_msg,
            });
            let _ = &mut files;
            return Ok(StarRiverSendResult {
                sent_files: names,
                total_bytes: total_sent,
                elapsed_ms: std::cmp::max(1, send_sw.elapsed().as_millis() as i64),
            });
        }
    }
    drop(dummy_p2p_listener);
    drop(dummy_guard);
    Err(StarRiverError::timeout("等待对方接受超时"))
}

async fn sleep_with_cancel(ms: u64, ct: &CancellationToken) -> Result<(), StarRiverError> {
    let sw = Instant::now();
    while sw.elapsed().as_millis() < ms as u128 {
        if ct.is_cancelled() {
            return Err(StarRiverError::operation_canceled("The operation was canceled."));
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if ct.is_cancelled() {
        return Err(StarRiverError::operation_canceled("The operation was canceled."));
    }
    Ok(())
}

async fn send_meta_async(
    ch: &Arc<AsyncMutex<BufferedTcpChannel>>,
    key: &[u8],
    display_name: &str,
    node_id: &str,
    kind: StarRiverPeerKind,
    peer_hdr: Option<ChannelHeader>,
    seq: &mut u64,
    ct: &CancellationToken,
) -> Result<(), StarRiverError> {
    let inner_seq = if kind == StarRiverPeerKind::Harmony && peer_hdr.is_some() {
        peer_hdr.unwrap().f2
    } else {
        rand_u64()
    };
    let info_hdr = if kind == StarRiverPeerKind::Harmony && peer_hdr.is_some() {
        peer_hdr.unwrap()
    } else {
        ChannelHeader {
            f0: PEER_META_FRAME,
            f1: 5,
            f2: inner_seq,
            f3: 0,
            f4: 0,
        }
    };
    let info = build_meta_info_json(display_name, node_id, kind == StarRiverPeerKind::Apple);
    let s1 = *seq;
    *seq += 1;
    let frame1 = seal_channel_frame(
        key,
        (info_hdr.f0, info_hdr.f1, info_hdr.f2, info_hdr.f3, info_hdr.f4),
        info.as_bytes(),
        s1,
    )?;
    ch.lock().await.write_async(&frame1, ct).await?;
    let s2 = *seq;
    *seq += 1;
    let frame2 = seal_channel_frame(
        key,
        (PEER_META_ACK_FRAME, 5, inner_seq, 0, 0),
        PEER_META_ACK_BYTES,
        s2,
    )?;
    ch.lock().await.write_async(&frame2, ct).await?;
    Ok(())
}

async fn wait_for_preview_ok_with_flag(
    byte_chan: &Arc<AsyncMutex<BufferedTcpChannel>>,
    byte_key: &[u8],
    session_key: &[u8],
    preview_ok_flag: &Arc<AtomicBool>,
    timeout_ms: i64,
    ct: &CancellationToken,
) {
    let sw = Instant::now();
    while sw.elapsed().as_millis() < timeout_ms as u128 && !ct.is_cancelled() {
        if preview_ok_flag.load(Ordering::SeqCst) {
            return;
        }
        let bf = {
            let mut c = byte_chan.lock().await;
            c.try_read_bytes_frame_async(byte_key, 100, ct).await
        };
        if let Ok(Some((_seq, plain))) = bf {
            let processed: Result<bool, StarRiverError> = (|| {
                let raw = frame_encode(ENVELOPE_MODULE, 0, 0, &plain, true)?;
                let body = open_encrypted_channel_frame(&raw, session_key)?;
                for (t, v) in tlv_list(&body, 64)? {
                    if t != 1 {
                        continue;
                    }
                    for (ft, fv) in tlv_list(&v, 64)? {
                        if ft == 8 && ascii_string(&fv) == "previewOK" {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            })();
            if let Ok(true) = processed {
                return;
            }
        }
    }
}

async fn send_dfile_batch_async(
    file_chan: &mut BufferedTcpChannel,
    file_key: &[u8],
    cipher: DFileCipher,
    peer_kind: StarRiverPeerKind,
    trans_no: u16,
    batch: &[OutgoingItem],
    peer_name: &str,
    peer_ip: &str,
    prior_sent: i64,
    grand_total: i64,
    sw_total: Instant,
    ct: &CancellationToken,
    inner: &Arc<EngineInner>,
) -> Result<i64, StarRiverError> {
    if peer_kind == StarRiverPeerKind::Apple {
        file_chan
            .write_async(&build_congest_frame(), ct)
            .await?;
    }

    let entries: Vec<(u16, u64, String)> = batch
        .iter()
        .map(|f| (f.id, f.size as u64, f.rel_path.clone()))
        .collect();
    for mpkt in dfile_build_manifest_packets(&entries, trans_no)? {
        let sealed = dfile_seal_control(cipher, peer_kind, file_key, &mpkt)?;
        file_chan.write_async(&sealed, ct).await?;
    }

    let mut sent_ids: HashSet<u16> = HashSet::new();
    let mut done_ids: HashSet<u16> = HashSet::new();
    let mut batch_written: i64 = 0;
    let mut last_activity = Instant::now();
    let mut last_emit: Option<Instant> = None;
    let mut read_buf = vec![0u8; DFILE_MAX_CONTENT];
    const FLUSH_THRESHOLD: usize = 512 * 1024;
    let mut batch_buf = vec![0u8; FLUSH_THRESHOLD + 70000];

    while !ct.is_cancelled() {
        if last_activity.elapsed().as_secs_f64() > 60.0 {
            return Err(StarRiverError::timeout("等待接收端 DFile 响应超时"));
        }
        let wf = file_chan.try_read_dfile_async(15, ct).await?;
        let Some(wf) = wf else { continue };
        last_activity = Instant::now();
        let hdr = parse_dfile_header(&wf)?;
        let (kind, flags, sess, tr, sz) =
            (hdr.kind, hdr.flags, hdr.session, hdr.trans, hdr.size);
        let pl = &wf[8..8 + sz];

        if kind == 11 || kind == 5 {
            continue;
        }
        if kind == 9 {
            return Err(StarRiverError::operation_canceled("接收端中止了本次传输"));
        }
        if kind == 22 {
            sleep_with_cancel(20, ct).await?;
            continue;
        }
        if kind == 13 {
            sleep_with_cancel(50, ct).await?;
            continue;
        }

        if kind == 2 || kind == 3 {
            let inner_plain = dfile_open_control(cipher, file_key, (kind, flags, sess, tr), pl)?;
            for id in parse_ids(&inner_plain) {
                if !sent_ids.insert(id) {
                    continue;
                }
                let Some(item) = batch.iter().find(|x| x.id == id) else {
                    continue;
                };
                let mut fs_file = File::open(&item.full_path)?;
                let mut chunk_seq: u32 = 0;
                let mut offset: i64 = 0;
                let mut batch_pos: usize = 0;
                while offset < item.size {
                    let n = fs_file.read(&mut read_buf)?;
                    if n == 0 {
                        break;
                    }
                    offset += n as i64;
                    let dflag = if offset >= item.size {
                        3u8
                    } else if chunk_seq == 0 {
                        0u8
                    } else {
                        1u8
                    };
                    let pkt_len = dfile_build_data_block_into(
                        cipher,
                        file_key,
                        &read_buf[..n],
                        chunk_seq,
                        dflag,
                        item.id,
                        tr,
                        &mut batch_buf[batch_pos..],
                    )?;
                    chunk_seq = chunk_seq.wrapping_add(1);
                    batch_pos += pkt_len;
                    batch_written += n as i64;

                    if batch_pos >= FLUSH_THRESHOLD {
                        file_chan
                            .write_async(&batch_buf[..batch_pos], ct)
                            .await?;
                        batch_pos = 0;
                        last_activity = Instant::now();
                    }
                    let emit = last_emit
                        .map(|t| t.elapsed().as_millis() >= 180)
                        .unwrap_or(true);
                    if emit {
                        last_emit = Some(Instant::now());
                        let now_sent = prior_sent + batch_written;
                        let elapsed = sw_total.elapsed().as_secs_f64();
                        let mbps = now_sent as f64 / 1_048_576.0 / elapsed.max(0.05);
                        inner.progress(StarRiverTransferProgress {
                            direction: "send".to_string(),
                            peer_name: peer_name.to_string(),
                            peer_ip: peer_ip.to_string(),
                            current_file: item.name.clone(),
                            bytes_transferred: now_sent,
                            total_bytes: grand_total,
                            speed_mbps: mbps,
                            completed: false,
                            success: true,
                            status_message: format!("正在发送 {}", item.name),
                        });
                    }
                }
                if batch_pos > 0 {
                    file_chan
                        .write_async(&batch_buf[..batch_pos], ct)
                        .await?;
                }
            }
        } else if kind == 6 {
            let inner_plain = dfile_open_control(cipher, file_key, (kind, flags, sess, tr), pl)?;
            for id in parse_ids(&inner_plain) {
                done_ids.insert(id);
            }
            if done_ids.len() >= batch.len() {
                let ack = dfile_seal_control(
                    cipher,
                    peer_kind,
                    file_key,
                    &assemble_dfile_packet(7, 0, 0, tr, &[]),
                )?;
                for i in 0..3 {
                    if let Err(e) = file_chan.write_async(&ack, ct).await {
                        if i > 0 {
                            break;
                        } else {
                            return Err(e);
                        }
                    }
                    if i < 2 {
                        sleep_with_cancel(15, ct).await?;
                    }
                }
                return Ok(batch_written);
            } else {
                let ack = dfile_seal_control(
                    cipher,
                    peer_kind,
                    file_key,
                    &assemble_dfile_packet(7, 0, 0, tr, &[]),
                )?;
                let _ = file_chan.write_async(&ack, ct).await;
            }
        }
    }
    Err(StarRiverError::operation_canceled("发送已取消"))
}

// =========================================================================
// Protocol Builders & Path/Clipboard Utilities
// =========================================================================

fn parse_secure_version(cap_resp: &[u8]) -> i32 {
    let attempt = (|| -> Result<i32, StarRiverError> {
        let env = open_envelope_with_meta(cap_resp)?;
        if env.mode != 0 {
            return Ok(1);
        }
        let fields = require_tlv(&env.body, 3)?;
        let mut off = 0usize;
        let tag = varint_decode(&fields, &mut off)?;
        let len = varint_decode(&fields, &mut off)? as usize;
        if tag != 1 || len > 10 || off + len > fields.len() {
            return Ok(1);
        }
        let s = ascii_string(&fields[off..off + len]);
        if s.is_empty() {
            return Ok(0);
        }
        match s.trim().parse::<i32>() {
            Ok(v) => Ok(v & 1),
            Err(_) => Ok(0),
        }
    })();
    attempt.unwrap_or(1)
}

fn build_offer_tlv(
    names: &[String],
    total_bytes: i64,
    display_name: &str,
    is_apple: bool,
    top_dirs: i32,
) -> Result<Vec<u8>, StarRiverError> {
    let send_type = if top_dirs > 0 {
        "4"
    } else if names.iter().all(|n| {
        let ext = path_extension_trimmed(n).to_lowercase();
        GALLERY_EXTS.contains(&ext.as_str())
    }) {
        "0"
    } else {
        "3"
    };

    let mut hist: BTreeMap<String, i32> = BTreeMap::new();
    for n in names {
        let ext = path_extension_trimmed(n).to_lowercase();
        *hist.entry(ext).or_insert(0) += 1;
    }
    let summary = if is_apple {
        let parts: Vec<String> = hist
            .iter()
            .map(|(k, v)| {
                if k.is_empty() {
                    format!("\"\": {}", v)
                } else {
                    format!("\".{}\" : {}", k, v)
                }
            })
            .collect();
        format!("{{  {}}}", parts.join(", "))
    } else {
        let parts: Vec<String> = hist
            .iter()
            .map(|(k, v)| format!("\"{}\":{}", k, v))
            .collect();
        format!("{{{}}}", parts.join(","))
    };

    let pairs: [(u64, String); 8] = [
        (1, send_type.to_string()),
        (2, display_name.to_string()),
        (3, names.len().to_string()),
        (4, total_bytes.to_string()),
        (5, top_dirs.to_string()),
        (6, names.len().to_string()),
        (7, summary),
        (16, if is_apple { "1" } else { "0" }.to_string()),
    ];
    let mut ms = Vec::new();
    for (t, v) in pairs {
        ms.extend_from_slice(&tlv_encode(t, v.as_bytes())?);
    }
    tlv_encode(7, &ms)
}

fn build_tag4_offer(local_ip: &str) -> Result<Vec<u8>, StarRiverError> {
    tlv_encode(
        4,
        &concat_bytes(&[
            tlv_encode(1, &[])?,
            tlv_encode(2, &[])?,
            tlv_encode(3, &[])?,
            tlv_encode(4, &ascii_bytes(local_ip))?,
        ])?,
    )
}

fn build_tag5_reply(local_ip: &str) -> Result<Vec<u8>, StarRiverError> {
    tlv_encode(
        5,
        &concat_bytes(&[
            tlv_encode(1, &[])?,
            tlv_encode(2, &[])?,
            tlv_encode(3, b"true")?,
            tlv_encode(4, &ascii_bytes(local_ip))?,
        ])?,
    )
}

fn build_tag10_addr(local_ip: &str) -> Result<Vec<u8>, StarRiverError> {
    tlv_encode(10, &tlv_encode(1, &ascii_bytes(local_ip))?)
}

fn build_meta_info_json(display_name: &str, node_hex: &str, apple: bool) -> String {
    let safe_name = json_serialize_string(display_name);
    if apple {
        format!(
            "{{\"DEVICE_NAME\":{},\"DEVICE_TYPE_ID\":{},\"FLAG\":100,\"META_AUTH_CAPA\":1,\"META_NODE_ID\":\"{}\",\"TOKEN_ID\":\"0000000000000000000000000000000000000000000000000000000000000001\"}}",
            safe_name, DEVICE_TYPE_PC, node_hex
        )
    } else {
        format!(
            "{{\"DEVICE_NAME\":{},\"DEVICE_TYPE_ID\":{},\"META_NODE_ID\":\"{}\",\"FLAG\":100}}",
            safe_name, DEVICE_TYPE_PC, node_hex
        )
    }
}

fn build_byte_handshake(
    session_key: &[u8],
    identity: &str,
    node_id: &str,
    byte_key: &[u8],
    kind: StarRiverPeerKind,
) -> Result<Vec<u8>, StarRiverError> {
    let apple = kind == StarRiverPeerKind::Apple;
    let dev_id = if apple { node_id } else { identity };
    let cbus = if apple {
        format!("IShareSenderBytesSession_{}", identity)
    } else {
        "IShareSenderBytesSession".to_string()
    };
    let tc = if apple { 19u32 } else { 0u32 };
    let bt = if apple { 2u32 } else { 1u32 };
    let flags = if apple { 0x90u32 } else { 0x94u32 };
    let json = format!(
        "{{\"CODE\":1,\"API_VERSION\":2,\"BUS_NAME\":\"IShareReceiverBytesSession\",\"CLIENT_BUS_NAME\":\"{}\",\"PKG_NAME\":\"{}\",\"MTU_SIZE\":4194304,\"TRANS_CAPABILITY\":{},\"ROUTE_TYPE\":2,\"DEVICE_ID\":\"{}\",\"BUSINESS_TYPE\":{},\"TRANS_FLAGS\":2,\"SESSION_KEY\":\"{}\"}}\0",
        cbus,
        PKG_NAME,
        tc,
        dev_id,
        bt,
        base64_encode(byte_key)
    );
    let wire = seal_channel_frame(
        session_key,
        (FRAME_MAGIC_WORD, 6, rand_u64(), flags, 0),
        json.as_bytes(),
        0,
    )?;
    Ok(wire[FRAME_HEADER_SIZE..].to_vec())
}

fn build_file_channel_request(
    local_ip: &str,
    identity: &str,
    node_id: &str,
    file_key: &[u8],
    kind: StarRiverPeerKind,
) -> Vec<u8> {
    let k64 = base64_encode(file_key);
    let apple = kind == StarRiverPeerKind::Apple;
    let dev_id = if apple { node_id } else { identity };
    let json = if apple {
        format!(
            "{{\"MY_CHANNEL_ID\":2,\"MY_IP\":\"{}\",\"DEVICE_ID\":\"{}\",\"CODE\":1538,\"API_VERSION\":2,\"CHANNEL_TYPE\":1,\"STREAM_TYPE\":0,\"UDP_CONN_TYPE\":1,\"BUS_NAME\":\"IShareReceiverFileSession\",\"BUSINESS_TYPE\":3,\"CLIENT_BUS_NAME\":\"IShareSenderFileSession_{}\",\"PKG_NAME\":\"{}\",\"TRANS_CAPABILITY\":19,\"UDP_CHANNEL_CAPABILITY\":0,\"SESSION_KEY\":\"{}\"}}\0",
            local_ip, dev_id, identity, PKG_NAME, k64
        )
    } else {
        format!(
            "{{\"MY_CHANNEL_ID\":1,\"MY_IP\":\"{}\",\"DEVICE_ID\":\"{}\",\"CODE\":1538,\"API_VERSION\":2,\"BUSINESS_TYPE\":3,\"STREAM_TYPE\":255,\"CHANNEL_TYPE\":1,\"UDP_CONN_TYPE\":1,\"BUS_NAME\":\"IShareReceiverFileSession\",\"CLIENT_BUS_NAME\":\"IShareSenderFileSession\",\"PKG_NAME\":\"{}\",\"TRANS_CAPABILITY\":0,\"SESSION_KEY\":\"{}\"}}\0",
            local_ip, dev_id, PKG_NAME, k64
        )
    };
    json.into_bytes()
}

fn build_preview_payload(files: &[OutgoingItem]) -> Result<Vec<u8>, StarRiverError> {
    let joined = files
        .iter()
        .map(|f| f.name.clone())
        .collect::<Vec<_>>()
        .join("|");
    let mut stamps: Vec<String> = Vec::with_capacity(files.len());
    let mut details: Vec<String> = Vec::with_capacity(files.len());
    for f in files {
        let millis = fs::metadata(&f.full_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            });
        stamps.push(millis.to_string());
        details.push(format!("\"{}\"", format_local_datetime(millis)));
    }
    let meta = format!(
        "{{\"date_added\":[{}],\"date_taken\":[{}],\"detail_time\":[{}]}}",
        stamps.join(","),
        stamps.join(","),
        details.join(",")
    );
    let inner = concat_bytes(&[
        tlv_encode(11, joined.as_bytes())?,
        tlv_encode(13, meta.as_bytes())?,
    ])?;
    tlv_encode(8, &inner)
}

fn format_local_datetime(millis: i64) -> String {
    // Civil UTC date formatting; kept dependency-free to match the
    // `yyyy:MM:dd HH:mm:ss` shape used by the C# preview metadata.
    let secs = millis.div_euclid(1000);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}:{:02}:{:02} {:02}:{:02}:{:02}",
        year, m, d, hh, mm, ss
    )
}

fn merge_manifest(
    expected: &mut Vec<(u16, i64, String)>,
    empty: &mut Vec<(u16, String)>,
    data: &[u8],
) {
    if data.len() < 2 {
        return;
    }
    let mut seen: HashSet<u16> = expected
        .iter()
        .map(|x| x.0)
        .chain(empty.iter().map(|x| x.0))
        .collect();
    let mut off = 2usize;
    while off + 12 <= data.len() {
        let id = u16::from_be_bytes([data[off], data[off + 1]]);
        let fsize =
            u64::from_be_bytes(data[off + 2..off + 10].try_into().unwrap()) as i64;
        let nlen = u16::from_be_bytes([data[off + 10], data[off + 11]]) as usize;
        off += 12;
        if off + nlen > data.len() {
            break;
        }
        let name = String::from_utf8_lossy(&data[off..off + nlen]).into_owned();
        off += nlen;
        if !seen.insert(id) {
            continue;
        }
        if fsize == 0 {
            empty.push((id, name));
            continue;
        }
        if name.trim().is_empty() {
            continue;
        }
        if expected.len() + empty.len() >= 4096 {
            break;
        }
        expected.push((id, fsize, name));
    }
}

fn parse_ids(inner: &[u8]) -> Vec<u16> {
    let mut ids = Vec::new();
    if inner.len() <= 8 {
        return ids;
    }
    let mut i = 8usize;
    while i + 2 <= inner.len() {
        ids.push(u16::from_be_bytes([inner[i], inner[i + 1]]));
        i += 2;
    }
    ids
}

fn collect_outgoing_files(paths: &[String]) -> (Vec<OutgoingItem>, i32) {
    let mut list: Vec<OutgoingItem> = Vec::new();
    let mut top_dirs = 0i32;
    for p in paths {
        let path = Path::new(p);
        if path.is_dir() {
            let trimmed = p.trim_end_matches(['\\', '/']);
            let root_name = Path::new(trimmed)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if root_name.is_empty() {
                continue;
            }
            let before = list.len();
            walk_dir(path, &root_name, 0, &mut list);
            if list.len() > before {
                top_dirs += 1;
            }
        } else if path.is_file() {
            if let Ok(meta) = fs::metadata(path) {
                let name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let full = fs::canonicalize(path)
                    .map(|c| c.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| p.clone());
                list.push(OutgoingItem {
                    id: (list.len() + 1) as u16,
                    name: name.clone(),
                    rel_path: name,
                    full_path: full,
                    size: meta.len() as i64,
                });
            }
        }
    }
    (list, top_dirs)
}

fn walk_dir(dir: &Path, prefix: &str, depth: usize, list: &mut Vec<OutgoingItem>) {
    if depth > 24 || list.len() >= 4096 {
        return;
    }
    let mut files: Vec<_> = match fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
        Err(_) => Vec::new(),
    };
    files.sort_by(|a, b| {
        a.to_string_lossy()
            .to_lowercase()
            .cmp(&b.to_string_lossy().to_lowercase())
    });
    for f in files {
        if list.len() >= 4096 {
            return;
        }
        if f.is_file() {
            let name = f
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let size = fs::metadata(&f).map(|m| m.len() as i64).unwrap_or(0);
            list.push(OutgoingItem {
                id: (list.len() + 1) as u16,
                name: name.clone(),
                rel_path: format!("{}/{}", prefix, name),
                full_path: f.to_string_lossy().into_owned(),
                size,
            });
        }
    }
    let mut subdirs: Vec<_> = match fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect(),
        Err(_) => Vec::new(),
    };
    subdirs.sort_by(|a, b| {
        a.to_string_lossy()
            .to_lowercase()
            .cmp(&b.to_string_lossy().to_lowercase())
    });
    for sub in subdirs {
        let sn = sub
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        walk_dir(&sub, &format!("{}/{}", prefix, sn), depth + 1, list);
    }
}

fn is_clipboard_file_name(name: &str) -> bool {
    let base_name = name
        .split(['/', '\\'])
        .last()
        .unwrap_or("")
        .trim();
    base_name.eq_ignore_ascii_case("Huawei Share.txt")
}

fn decode_clipboard_bytes(raw: &[u8]) -> String {
    if raw.len() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
        return String::from_utf8_lossy(&raw[3..]).into_owned();
    }
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let units: Vec<u16> = raw[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn sanitize_segment(seg: &str) -> String {
    let invalid = |c: char| {
        (c as u32) < 32
            || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
    };
    let mut sb = String::with_capacity(seg.len());
    for c in seg.chars() {
        sb.push(if invalid(c) { '_' } else { c });
    }
    let mut clean = sb.trim().trim_end_matches('.').to_string();
    if clean.is_empty() || clean == "." || clean == ".." {
        return "received.bin".to_string();
    }
    let stem = Path::new(&clean)
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    if RESERVED_WIN_NAMES
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&stem))
    {
        clean = format!("_{}", clean);
    }
    if clean.chars().count() > 120 {
        clean = clean.chars().take(120).collect();
    }
    clean
}

fn resolve_safe_destination(dest_root: &str, rel_name: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for s in rel_name.split(['/', '\\']).filter(|s| !s.is_empty()) {
        if s == "." || s == ".." {
            continue;
        }
        if s.len() == 2 && s.as_bytes()[1] == b':' {
            continue;
        }
        parts.push(sanitize_segment(s));
    }
    if parts.is_empty() {
        parts.push("received.bin".to_string());
    }
    let mut full = PathBuf::from(dest_root);
    for p in parts {
        full.push(p);
    }
    ensure_unique_path(&full.to_string_lossy())
}

fn ensure_unique_path(path: &str) -> String {
    let part = format!("{}.part", path);
    if !Path::new(path).exists() && !Path::new(&part).exists() {
        return path.to_string();
    }
    let path_buf = PathBuf::from(path);
    let dir = path_buf
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| ".".to_string());
    let stem = path_buf
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = path_buf
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();
    for i in 1..10000 {
        let cand = Path::new(&dir)
            .join(format!("{} ({}){}", stem, i, ext))
            .to_string_lossy()
            .into_owned();
        let cand_part = format!("{}.part", cand);
        if !Path::new(&cand).exists() && !Path::new(&cand_part).exists() {
            return cand;
        }
    }
    Path::new(&dir)
        .join(format!("{}_{}{}", stem, random_hex(3), ext))
        .to_string_lossy()
        .into_owned()
}

fn concat_bytes(parts: &[Vec<u8>]) -> Result<Vec<u8>, StarRiverError> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(p);
    }
    Ok(out)
}

fn rand_u64() -> u64 {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    u64::from_le_bytes(b)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}

fn random_hex(nbytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = random_bytes(nbytes);
    let mut out = String::with_capacity(nbytes * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn format_bytes(bytes: i64) -> String {
    if bytes >= 1024i64 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024i64 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn ascii_bytes(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
        .collect()
}

fn ascii_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if b < 0x80 { b as char } else { '?' })
        .collect()
}

fn cs_bool(v: bool) -> &'static str {
    if v {
        "True"
    } else {
        "False"
    }
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    let mut i = 0usize;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 {
        let n = (data[i] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rem == 2 {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push('=');
    }
    out
}

fn base64_decode(s: &str) -> Result<Vec<u8>, StarRiverError> {
    let mut values: Vec<u8> = Vec::new();
    for b in s.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            values.push(64);
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(StarRiverError::format(
                    "The input is not a valid Base-64 string.",
                ))
            }
        };
        values.push(v);
    }
    if values.len() % 4 != 0 {
        return Err(StarRiverError::format(
            "The input is not a valid Base-64 string.",
        ));
    }
    let mut out = Vec::with_capacity(values.len() / 4 * 3);
    for chunk in values.chunks(4) {
        let pad = chunk.iter().filter(|&&v| v == 64).count();
        if pad > 2 {
            return Err(StarRiverError::format(
                "The input is not a valid Base-64 string.",
            ));
        }
        let a = chunk[0] as u32;
        let b = chunk[1] as u32;
        let c = if chunk[2] == 64 { 0 } else { chunk[2] as u32 };
        let d = if chunk[3] == 64 { 0 } else { chunk[3] as u32 };
        if a >= 64 || b >= 64 {
            return Err(StarRiverError::format(
                "The input is not a valid Base-64 string.",
            ));
        }
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if pad < 1 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

fn path_extension_trimmed(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base.rfind('.') {
        Some(idx) if idx + 1 < base.len() => base[idx + 1..].to_string(),
        _ => String::new(),
    }
}

fn json_serialize_string(value: &str) -> String {
    let mut out = String::new();
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\'' | '+' | '`' => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c if (c as u32) < 0x20 || (c as u32) > 0x7E => {
                let code = c as u32;
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{:04X}", code));
                } else {
                    let v = code - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{:04X}\\u{:04X}", hi, lo));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

impl fmt::Debug for BufferedTcpChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufferedTcpChannel")
            .field("peer_ip", &self.peer_ip)
            .field("local_ip", &self.local_ip)
            .field("is_eof", &self.is_eof)
            .finish()
    }
}
