//! Rust rewrite of the Fenxiang Windows service layer and the
//! share send/receive orchestration engines.

pub mod background_runner;
pub mod modem_share_engine;
pub mod p2p_gc_probe;
pub mod service_installer;
pub mod share_receive_engine;
pub mod share_send_engine;
pub mod user_session_notifier;
pub mod windows_service_host;

use std::fmt;
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use tokio::sync::Notify;

/// Wrapper for WinRT/Win32 handle-owning radio objects whose underlying
/// windows-rs interfaces are not automatically marked `Send`. All access is
/// serialized by the owning mutex / single task in this crate.

/// Boxed future wrapper asserting `Send` for futures that borrow single-task
/// windows-rs objects. The future is only ever polled by the owning task.
pub(crate) struct SendFuture<F>(pub Pin<Box<F>>);

// SAFETY: callers only poll the wrapped future from one task at a time.
unsafe impl<F> Send for SendFuture<F> {}

impl<F: Future> Future for SendFuture<F> {
    type Output = F::Output;

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

pub(crate) struct SendWrapper<T>(T);

// SAFETY: the wrapped handles are only used from the owning engine's
// serialized tasks; no cross-thread aliasing of the underlying interface
// occurs beyond what the locking around ReceiveState already enforces.
unsafe impl<T> Send for SendWrapper<T> {}
unsafe impl<T> Sync for SendWrapper<T> {}

impl<T> SendWrapper<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T> Deref for SendWrapper<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for SendWrapper<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

// ---------------------------------------------------------------------------
// Cancellation token (port of System.Threading.CancellationToken)
// ---------------------------------------------------------------------------

struct CancelInner {
    cancelled: AtomicBool,
    notify: Notify,
    children: Mutex<Vec<Weak<CancelInner>>>,
}

impl CancelInner {
    fn cancel(&self) {
        if self.cancelled.swap(true, Ordering::SeqCst) {
            return;
        }
        self.notify.notify_waiters();
        let children: Vec<Arc<CancelInner>> = {
            let mut guard = match self.children.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            guard
                .drain(..)
                .filter_map(|weak| weak.upgrade())
                .collect()
        };
        for child in children {
            child.cancel();
        }
    }
}

/// A lightweight cloneable cancellation token matching the C# semantics
/// used by the service engines.
#[derive(Clone, Default)]
pub struct CancellationToken {
    inner: Option<Arc<CancelInner>>,
}

impl CancellationToken {
    /// Creates a fresh uncancelled token.
    pub fn new() -> Self {
        Self {
            inner: Some(Arc::new(CancelInner {
                cancelled: AtomicBool::new(false),
                notify: Notify::new(),
                children: Mutex::new(Vec::new()),
            })),
        }
    }

    /// A token that is never cancelled (C# `CancellationToken.None`).
    pub fn none() -> Self {
        Self { inner: None }
    }

    pub fn is_none(&self) -> bool {
        self.inner.is_none()
    }

    pub fn is_cancelled(&self) -> bool {
        match &self.inner {
            Some(inner) => inner.cancelled.load(Ordering::SeqCst),
            None => false,
        }
    }

    pub fn cancel(&self) {
        if let Some(inner) = &self.inner {
            inner.cancel();
        }
    }

    /// Creates a child token cancelled whenever either this token or the
    /// child itself is cancelled.
    pub fn child(&self) -> Self {
        let child = Self::new();
        if let Some(parent) = &self.inner {
            if let Some(child_inner) = &child.inner {
                if let Ok(mut guard) = parent.children.lock() {
                    guard.push(Arc::downgrade(child_inner));
                }
            }
            if parent.cancelled.load(Ordering::SeqCst) {
                child.cancel();
            }
        }
        child
    }

    /// Completes once the token is cancelled.
    pub async fn cancelled(&self) {
        loop {
            let Some(inner) = &self.inner else {
                std::future::pending::<()>().await;
                return;
            };
            let notified = inner.notify.notified();
            tokio::pin!(notified);
            // Register before checking the flag so a concurrent `cancel`
            // between the check and `await` cannot be lost.
            notified.as_mut().enable();
            if inner.cancelled.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }
}

impl fmt::Debug for CancellationToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancellationToken")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Minimal secret-free startup log (port of Fenxiang.App StartupLog)
// ---------------------------------------------------------------------------

const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
static LOG_OVERRIDE_PATH: Mutex<Option<String>> = Mutex::new(None);
static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Redirects trace lines to an explicit path (service.log).
pub fn use_startup_log_path(path: &str) {
    if let Ok(mut guard) = LOG_OVERRIDE_PATH.lock() {
        *guard = Some(path.to_string());
    }
}

/// Clears the trace file; returns false on any error.
pub fn clear_startup_log(explicit_path: Option<&str>) -> bool {
    let path = resolve_log_path(explicit_path);
    let _guard = LOG_LOCK.lock();
    match std::fs::write(path, "") {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn resolve_log_path(explicit_path: Option<&str>) -> std::path::PathBuf {
    if let Some(path) = explicit_path.filter(|p| !p.is_empty()) {
        return std::path::PathBuf::from(path);
    }
    if let Ok(guard) = LOG_OVERRIDE_PATH.lock() {
        if let Some(path) = guard.as_ref().filter(|p| !p.is_empty()) {
            return std::path::PathBuf::from(path);
        }
    }
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    std::path::Path::new(&local).join("Fenxiang").join("startup.log")
}

/// Appends one fixed event tag with a UTC timestamp. Never fails the caller.
pub fn startup_log_write(event_tag: &str) {
    let path = resolve_log_path(None);
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let timestamp = crate::background_runner::timestamp_o();
    let line = format!("{} {}\n", timestamp, event_tag);
    let _guard = LOG_LOCK.lock();
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = std::fs::write(&path, "");
        }
    }
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(line.as_bytes());
    }
}

// ---------------------------------------------------------------------------
// Shared engine error type
// ---------------------------------------------------------------------------

pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[derive(Debug, Clone)]
pub enum ServiceEngineError {
    Cancelled,
    Timeout(String),
    InvalidOperation(String),
    ObjectDisposed(String),
    Argument(String),
    ArgumentOutOfRange(String),
    InvalidData(String),
    Io(String),
    FileNotFound(String),
    Unauthorized(String),
    Network(String),
    Radio(fenxiang_radio::RadioError),
    Dtcp(fenxiang_core::protocol::dtcp::DtcpError),
    Dfile(fenxiang_core::protocol::dfile::DfileError),
    Protocol(fenxiang_core::protocol::ProtocolError),
    Auth(String),
    Identity(String),
    Internal(String),
}

impl ServiceEngineError {
    pub fn is_cancelled(&self) -> bool {
        matches!(self, ServiceEngineError::Cancelled)
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            ServiceEngineError::Cancelled => "OperationCanceledException",
            ServiceEngineError::Timeout(_) => "TimeoutException",
            ServiceEngineError::InvalidOperation(_) => "InvalidOperationException",
            ServiceEngineError::ObjectDisposed(_) => "ObjectDisposedException",
            ServiceEngineError::Argument(_) => "ArgumentException",
            ServiceEngineError::ArgumentOutOfRange(_) => "ArgumentOutOfRangeException",
            ServiceEngineError::InvalidData(_) => "InvalidDataException",
            ServiceEngineError::Io(_) => "IOException",
            ServiceEngineError::FileNotFound(_) => "FileNotFoundException",
            ServiceEngineError::Unauthorized(_) => "UnauthorizedAccessException",
            ServiceEngineError::Network(_) => "SocketException",
            ServiceEngineError::Radio(_) => "RadioException",
            ServiceEngineError::Dtcp(e) => e.type_name(),
            ServiceEngineError::Dfile(e) => e.type_name(),
            ServiceEngineError::Protocol(e) => e.type_name(),
            ServiceEngineError::Auth(_) => "AuthException",
            ServiceEngineError::Identity(_) => "IdentityException",
            ServiceEngineError::Internal(_) => "Exception",
        }
    }

    pub fn message(&self) -> String {
        match self {
            ServiceEngineError::Cancelled => "The operation was canceled.".to_string(),
            ServiceEngineError::Timeout(m)
            | ServiceEngineError::InvalidOperation(m)
            | ServiceEngineError::ObjectDisposed(m)
            | ServiceEngineError::Argument(m)
            | ServiceEngineError::ArgumentOutOfRange(m)
            | ServiceEngineError::InvalidData(m)
            | ServiceEngineError::Io(m)
            | ServiceEngineError::FileNotFound(m)
            | ServiceEngineError::Unauthorized(m)
            | ServiceEngineError::Network(m)
            | ServiceEngineError::Auth(m)
            | ServiceEngineError::Identity(m)
            | ServiceEngineError::Internal(m) => m.clone(),
            ServiceEngineError::Radio(e) => e.message().to_string(),
            ServiceEngineError::Dtcp(e) => e.message().to_string(),
            ServiceEngineError::Dfile(e) => e.message().to_string(),
            ServiceEngineError::Protocol(e) => e.message().to_string(),
        }
    }
}

impl fmt::Display for ServiceEngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for ServiceEngineError {}

impl From<std::io::Error> for ServiceEngineError {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::NotFound => ServiceEngineError::FileNotFound(e.to_string()),
            std::io::ErrorKind::PermissionDenied => ServiceEngineError::Unauthorized(e.to_string()),
            _ => ServiceEngineError::Io(e.to_string()),
        }
    }
}

impl From<fenxiang_radio::RadioError> for ServiceEngineError {
    fn from(e: fenxiang_radio::RadioError) -> Self {
        ServiceEngineError::Radio(e)
    }
}

impl From<fenxiang_core::protocol::dtcp::DtcpError> for ServiceEngineError {
    fn from(e: fenxiang_core::protocol::dtcp::DtcpError) -> Self {
        ServiceEngineError::Dtcp(e)
    }
}

impl From<fenxiang_core::protocol::dfile::DfileError> for ServiceEngineError {
    fn from(e: fenxiang_core::protocol::dfile::DfileError) -> Self {
        ServiceEngineError::Dfile(e)
    }
}

impl From<fenxiang_core::protocol::ProtocolError> for ServiceEngineError {
    fn from(e: fenxiang_core::protocol::ProtocolError) -> Self {
        ServiceEngineError::Protocol(e)
    }
}

impl From<fenxiang_core::auth::AuthError> for ServiceEngineError {
    fn from(e: fenxiang_core::auth::AuthError) -> Self {
        ServiceEngineError::Auth(e.to_string())
    }
}

impl From<fenxiang_core::identity::IdentityError> for ServiceEngineError {
    fn from(e: fenxiang_core::identity::IdentityError) -> Self {
        ServiceEngineError::Identity(e.to_string())
    }
}

/// Maps an unhandled error to the privacy-safe code used by status/events.
pub fn safe_error_code(error: &ServiceEngineError) -> String {
    match error {
        ServiceEngineError::Radio(radio) => {
            format!("radio_{}", radio.reason().as_str().to_lowercase())
        }
        ServiceEngineError::Protocol(fenxiang_core::protocol::ProtocolError::Unsupported(_)) => {
            "protocol_rejected".to_string()
        }
        ServiceEngineError::Protocol(fenxiang_core::protocol::ProtocolError::Ccmp(_))
        | ServiceEngineError::Protocol(fenxiang_core::protocol::ProtocolError::Incomplete(_)) => {
            "protocol_invalid".to_string()
        }
        ServiceEngineError::Protocol(fenxiang_core::protocol::ProtocolError::Crypto(_)) => {
            "crypto_failed".to_string()
        }
        ServiceEngineError::Dfile(_) => "dfile_failed".to_string(),
        ServiceEngineError::Dtcp(_) => "dtcp_failed".to_string(),
        ServiceEngineError::Network(_) => "network_failed".to_string(),
        ServiceEngineError::Cancelled | ServiceEngineError::Timeout(_) => "timeout".to_string(),
        _ => "internal_error".to_string(),
    }
}
