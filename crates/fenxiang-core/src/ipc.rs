use crate::config::{move_overwrite, try_delete, SharedDataPaths};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use thiserror::Error;

pub struct ServiceIpcModes;
impl ServiceIpcModes {
    pub const SERVICE: &'static str = "service";
    pub const TRAY: &'static str = "tray";
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("{0}")]
    InvalidArgument(String),
    #[error("{0}")]
    Io(String),
}

impl From<std::io::Error> for IpcError {
    fn from(e: std::io::Error) -> Self {
        IpcError::Io(e.to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceIpcDescriptor {
    pub port: i32,
    pub token: String,
    pub pid: i32,
    pub mode: String,
}

impl Default for ServiceIpcDescriptor {
    fn default() -> Self {
        Self {
            port: 0,
            token: String::new(),
            pid: 0,
            mode: ServiceIpcModes::SERVICE.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceIpcRequest {
    pub token: String,
    pub command: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_summary_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_timeout_ms: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accept_timeout_seconds: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modem_target_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modem_target_port: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modem_pin: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceIpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<ServiceStatusSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub send_result: Option<ServiceSendSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<ServiceDiscoveredDevice>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modem: Option<ModemStatusSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modem_disconnect: Option<ServiceModemDisconnectEvent>,
}

impl ServiceIpcResponse {
    pub fn failure(error: &str) -> Self {
        Self {
            ok: false,
            error: Some(error.to_string()),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceStatusSnapshot {
    pub running: bool,
    pub sending: bool,
    pub has_key: bool,
    pub status_text: String,
    pub save_directory: String,
    pub device_name: String,
    pub received_sequence: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_received_batch: Option<ServiceReceivedBatch>,
    pub send_event_sequence: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_send_event: Option<ServiceSendEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modem: Option<ModemStatusSnapshot>,
    pub modem_disconnect_sequence: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_modem_disconnect: Option<ServiceModemDisconnectEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceModemDisconnectEvent {
    pub sequence: i64,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub duration_seconds: i64,
    pub peer_device_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ModemStatusSnapshot {
    pub state: String,
    pub bound: bool,
    pub ready_for_bluetooth: bool,
    pub peer_device_name: String,
    pub transport_mode: String,
    pub peer_p2p_ip: String,
    pub dns_summary: String,
    pub mtu: i32,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub message: String,
}

impl Default for ModemStatusSnapshot {
    fn default() -> Self {
        Self {
            state: "idle".to_string(),
            bound: false,
            ready_for_bluetooth: false,
            peer_device_name: String::new(),
            transport_mode: String::new(),
            peer_p2p_ip: String::new(),
            dns_summary: String::new(),
            mtu: 0,
            rx_bytes: 0,
            tx_bytes: 0,
            message: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceReceivedBatch {
    pub sequence: i64,
    pub file_count: i32,
    pub total_bytes: i64,
    pub save_directory: String,
    pub first_file_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceSendEvent {
    pub sequence: i64,
    pub ok: bool,
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub sent_files: i32,
    pub total_bytes: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceSendSummary {
    pub ok: bool,
    pub target_summary_hex: String,
    pub file_count: i32,
    pub total_bytes: i64,
    pub dfile_percent100: bool,
    pub stage: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceDiscoveredDevice {
    pub summary_hex: String,
    pub device_name: String,
    pub has_fe35: bool,
    pub best_rssi_dbm: i32,
    pub seen_count: i32,
}

const MAX_REQUEST_LINE_BYTES: usize = 1024 * 1024;

type IpcHandler = Box<dyn Fn(&ServiceIpcRequest) -> ServiceIpcResponse + Send + Sync>;

/// Loopback IPC listener shared by the service and the tray.
pub struct ServiceIpcServer {
    listener: TcpListener,
    ipc_path: String,
    token: String,
    port: i32,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    disposed: bool,
}

impl ServiceIpcServer {
    pub fn new<F>(ipc_path: &str, handler: F, mode: Option<&str>) -> Result<Self, IpcError>
    where
        F: Fn(&ServiceIpcRequest) -> ServiceIpcResponse + Send + Sync + 'static,
    {
        if ipc_path.trim().is_empty() {
            return Err(IpcError::InvalidArgument(
                "ipcPath must not be blank".to_string(),
            ));
        }
        let full = std::path::absolute(ipc_path).unwrap_or_else(|_| Path::new(ipc_path).to_path_buf());
        let ipc_path = full.to_string_lossy().into_owned();
        let parent = full
            .parent()
            .ok_or_else(|| {
                IpcError::InvalidArgument("The IPC descriptor path has no directory.".to_string())
            })?
            .to_path_buf();
        let mode = match mode {
            Some(m) if !m.trim().is_empty() => m.to_string(),
            _ => ServiceIpcModes::SERVICE.to_string(),
        };

        fs::create_dir_all(&parent)?;
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port() as i32;

        let mut token_bytes = [0u8; 16];
        {
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut token_bytes);
        }
        let token = hex_lower(&token_bytes);

        let handler: Arc<IpcHandler> = Arc::new(Box::new(handler));
        let stop = Arc::new(AtomicBool::new(false));

        let mut server = Self {
            listener,
            ipc_path: ipc_path.clone(),
            token: token.clone(),
            port,
            stop: Arc::clone(&stop),
            accept_thread: None,
            disposed: false,
        };

        if let Err(e) = server.write_descriptor_atomic(
            port,
            &token,
            mode.as_str(),
        ) {
            return Err(e);
        }

        let accept_listener = server.listener.try_clone()?;
        let accept_handler = Arc::clone(&handler);
        let accept_stop = Arc::clone(&stop);
        let accept_token = token.clone();
        let accept_thread = thread::spawn(move || {
            accept_loop(accept_listener, accept_handler, accept_stop, accept_token);
        });
        server.accept_thread = Some(accept_thread);
        Ok(server)
    }

    pub fn port(&self) -> i32 {
        self.port
    }

    pub fn ipc_path(&self) -> &str {
        &self.ipc_path
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    fn write_descriptor_atomic(&mut self, port: i32, token: &str, mode: &str) -> Result<(), IpcError> {
        let descriptor = ServiceIpcDescriptor {
            port,
            token: token.to_string(),
            pid: std::process::id() as i32,
            mode: mode.to_string(),
        };
        let json = serde_json::to_string(&descriptor)
            .map_err(|e| IpcError::Io(e.to_string()))?;

        let temp = format!("{}.tmp-{}", self.ipc_path, random_hex_token(16));
        let result = (|| -> Result<(), IpcError> {
            fs::write(&temp, json.as_bytes())?;
            move_overwrite(&temp, &self.ipc_path)?;
            Ok(())
        })();
        let _ = try_delete(&temp);
        result?;

        if let Some(dir) = Path::new(&self.ipc_path).parent() {
            let _ = SharedDataPaths::ensure_shared_access(&dir.to_string_lossy());
        }
        Ok(())
    }

    fn delete_descriptor_if_owned(&self) {
        if !Path::new(&self.ipc_path).exists() {
            return;
        }
        let text = match fs::read(&self.ipc_path) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => return,
        };
        if let Ok(descriptor) = serde_json::from_str::<ServiceIpcDescriptor>(&text) {
            if descriptor.token == self.token {
                let _ = fs::remove_file(&self.ipc_path);
            }
        }
    }

    fn stop_internal(&mut self) {
        if self.disposed {
            return;
        }
        self.disposed = true;
        self.stop.store(true, Ordering::SeqCst);
        // Wake a blocking accept() if the platform did not honor nonblocking
        // mode; the accept loop checks `stop` before handling any connection.
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port as u16));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        self.delete_descriptor_if_owned();
    }

    /// Stops the listener, cancels in-flight handlers and removes the owned descriptor.
    pub fn dispose(&mut self) {
        self.stop_internal();
    }
}

impl Drop for ServiceIpcServer {
    fn drop(&mut self) {
        self.stop_internal();
    }
}

fn accept_loop(
    listener: TcpListener,
    handler: Arc<IpcHandler>,
    stop: Arc<AtomicBool>,
    token: String,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let handler = Arc::clone(&handler);
                let token = token.clone();
                thread::spawn(move || {
                    handle_client(stream, handler, token);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return,
        }
    }
}

fn handle_client(mut stream: TcpStream, handler: Arc<IpcHandler>, expected_token: String) {
    let _ = stream.set_nodelay(true);
    let _ = (|| -> Result<(), std::io::Error> {
        let reader_stream = stream.try_clone()?;
        let mut reader = BufReader::new(reader_stream);
        let mut raw_line: Vec<u8> = Vec::new();
        let n = reader
            .by_ref()
            .take((MAX_REQUEST_LINE_BYTES + 2) as u64)
            .read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            write_response(&mut stream, &ServiceIpcResponse::failure("invalid_request"))?;
            return Ok(());
        }
        let trimmed = if raw_line.ends_with(b"\n") {
            &raw_line[..raw_line.len() - 1]
        } else {
            &raw_line[..]
        };
        let trimmed = if trimmed.ends_with(b"\n") {
            &trimmed[..trimmed.len() - 1]
        } else {
            trimmed
        };
        let line_string = String::from_utf8_lossy(trimmed).into_owned();
        if line_string.trim().is_empty() || line_string.len() > MAX_REQUEST_LINE_BYTES {
            write_response(&mut stream, &ServiceIpcResponse::failure("invalid_request"))?;
            return Ok(());
        }

        let request: Option<ServiceIpcRequest> = serde_json::from_str(&line_string).ok();
        let request = match request {
            Some(r) if !r.command.trim().is_empty() => r,
            _ => {
                write_response(&mut stream, &ServiceIpcResponse::failure("invalid_request"))?;
                return Ok(());
            }
        };

        if !token_matches(&request.token, &expected_token) {
            write_response(&mut stream, &ServiceIpcResponse::failure("invalid_token"))?;
            return Ok(());
        }

        let response = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            (handler)(&request)
        })) {
            Ok(resp) => resp,
            Err(_) => ServiceIpcResponse::failure("internal_error"),
        };

        write_response(&mut stream, &response)?;
        Ok(())
    })();
}

fn token_matches(candidate: &str, expected: &str) -> bool {
    if candidate.is_empty() {
        return false;
    }
    constant_time_eq(candidate.as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_response(stream: &mut TcpStream, response: &ServiceIpcResponse) -> std::io::Result<()> {
    let mut json = serde_json::to_string(response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    json.push('\n');
    stream.write_all(json.as_bytes())?;
    stream.flush()
}

/// Un-elevated loopback client for the service/tray IPC.
pub struct ServiceIpcClient;

impl ServiceIpcClient {
    pub fn read_descriptor(ipc_path: &str) -> Option<ServiceIpcDescriptor> {
        if ipc_path.trim().is_empty() || !Path::new(ipc_path).exists() {
            return None;
        }
        let bytes = fs::read(ipc_path).ok()?;
        let json = String::from_utf8_lossy(&bytes);
        if json.trim().is_empty() {
            return None;
        }
        let descriptor: ServiceIpcDescriptor = serde_json::from_str(&json).ok()?;
        if descriptor.port < 1 || descriptor.port > 65535 {
            return None;
        }
        if descriptor.token.trim().is_empty() || descriptor.token.len() < 16 {
            return None;
        }
        if !descriptor.mode.trim().is_empty()
            && descriptor.mode != ServiceIpcModes::SERVICE
            && descriptor.mode != ServiceIpcModes::TRAY
        {
            return None;
        }
        Some(descriptor)
    }

    pub fn try_send(
        ipc_path: &str,
        request: &mut ServiceIpcRequest,
        timeout_ms: i32,
    ) -> Option<ServiceIpcResponse> {
        let descriptor = Self::read_descriptor(ipc_path)?;
        let timeout_ms = if timeout_ms <= 0 { 800 } else { timeout_ms };
        request.token = descriptor.token.clone();

        let addr = SocketAddr::from(([127, 0, 0, 1], descriptor.port as u16));
        let timeout = Duration::from_millis(timeout_ms as u64);
        let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let json = serde_json::to_string(request).ok()?;
        let mut payload = json.into_bytes();
        payload.push(b'\n');
        stream.write_all(&payload).ok()?;
        stream.flush().ok()?;
        let _ = stream.shutdown(Shutdown::Write);

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 || line.trim().is_empty() {
            return None;
        }
        serde_json::from_str::<ServiceIpcResponse>(line.trim()).ok()
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn random_hex_token(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex_lower(&buf)
}
