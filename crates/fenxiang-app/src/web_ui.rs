//! Minimal loopback HTTP/1.1 settings UI and REST API for the Fenxiang tray.
//!
//! Binds only `127.0.0.1:0`, injects a per-run token into the page and
//! protects every `/api/*` route with the `X-Fenxiang-Token` request header,
//! and embeds one dependency-free HTML document. No framework and no external
//! resource.

use crate::dialogs;
use crate::startup_log;
use fenxiang_core::auth::{AuthKeyLoader, LocalKeyExtractor};
use fenxiang_core::config::{
    AppConfig, AppConfigStore, SharedDataPaths, MAX_DEVICE_NAME_UTF8_BYTES,
};
use fenxiang_core::ipc::{
    ModemStatusSnapshot, ServiceIpcClient, ServiceIpcRequest, ServiceIpcResponse,
    ServiceStatusSnapshot,
};
use fenxiang_core::modem::dmodem_protocol::format_traffic_bytes;
use fenxiang_core::startup::{AutoStartManager, ContextMenuManager};
use fenxiang_core::update::{
    HttpResponseData, PublishVariant, ReleaseHttpClient, ReleaseUpdateClient,
    UpdateCheckResult, UpdateTransportError, Version,
};
use fenxiang_service::modem_share_engine::ModemShareEngine;
use fenxiang_service::service_installer::{ServiceInstaller, ServiceState};
use fenxiang_service::share_send_engine::ShareSendEngine;
use fenxiang_service::CancellationToken;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// Wraps a future that borrows single-task WinRT/Win32 radio objects so it can
/// be polled by one Tokio task. The future is never polled concurrently.
struct LocalSendFuture<F>(std::pin::Pin<Box<F>>);

// SAFETY: the wrapped future is polled exclusively from the owning task.
unsafe impl<F> Send for LocalSendFuture<F> {}

impl<F: std::future::Future> std::future::Future for LocalSendFuture<F> {
    type Output = F::Output;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        self.0.as_mut().poll(cx)
    }
}

pub const WEB_UI_HTML: &str = include_str!("web_ui.html");
pub const TOKEN_HEADER_NAME: &str = "X-Fenxiang-Token";
pub const TOKEN_BYTES: usize = 32;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Token
// ---------------------------------------------------------------------------

pub fn generate_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut token = String::with_capacity(TOKEN_BYTES * 2);
    for byte in bytes {
        token.push(HEX[(byte >> 4) as usize] as char);
        token.push(HEX[(byte & 0x0f) as usize] as char);
    }
    token
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn api_authorized(expected_token: &str, request: &HttpRequest) -> bool {
    match request.header(TOKEN_HEADER_NAME) {
        Some(candidate) => constant_time_eq(candidate.as_bytes(), expected_token.as_bytes()),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// HTTP parsing / serialization
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn query_value(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub fn parse_http_request(raw: &[u8]) -> Option<HttpRequest> {
    let header_end = find_bytes(raw, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let _version = parts.next()?;
    if method.is_empty() || !target.starts_with('/') {
        return None;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
    }

    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    if content_length > MAX_BODY_BYTES {
        return None;
    }
    let body_start = header_end + 4;
    let body = raw.get(body_start..body_start + content_length)?.to_vec();

    let (path, query_text) = match target.split_once('?') {
        Some((path, query)) => (path.to_string(), Some(query)),
        None => (target.clone(), None),
    };
    let mut query: Vec<(String, String)> = Vec::new();
    if let Some(query_text) = query_text {
        for pair in query_text.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = match pair.split_once('=') {
                Some((key, value)) => (key, value),
                None => (pair, ""),
            };
            query.push((percent_decode(key), percent_decode(value)));
        }
    }

    Some(HttpRequest {
        method,
        target,
        path,
        query,
        headers,
        body,
    })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let high = (bytes[i + 1] as char).to_digit(16);
                let low = (bytes[i + 2] as char).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push(((high << 4) | low) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn text(status: u16, content_type: &'static str, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type,
            body: body.into().into_bytes(),
        }
    }

    pub fn html(body: impl Into<String>) -> Self {
        Self::text(200, "text/html; charset=utf-8", body)
    }

    pub fn json_value(status: u16, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body,
        }
    }

    pub fn json_body(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    fn reason_phrase(&self) -> &'static str {
        match self.status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            500 => "Internal Server Error",
            _ => "OK",
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let header = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; frame-ancestors 'none'\r\n\r\n",
            self.status,
            self.reason_phrase(),
            self.content_type,
            self.body.len()
        );
        let mut bytes = header.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

fn json_error(status: u16, error: &str) -> HttpResponse {
    HttpResponse::json_value(status, &json!({ "ok": false, "error": error }))
}

// ---------------------------------------------------------------------------
// Backend / data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrafficStats {
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub rx_display: String,
    pub tx_display: String,
}

impl TrafficStats {
    pub fn new(rx_bytes: i64, tx_bytes: i64) -> Self {
        Self {
            rx_bytes,
            tx_bytes,
            rx_display: format_traffic_bytes(rx_bytes),
            tx_display: format_traffic_bytes(tx_bytes),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ModemStatusDto {
    pub state: String,
    pub bound: bool,
    pub ready_for_bluetooth: bool,
    pub transport_mode: String,
    pub mtu: i32,
    pub rx_bytes: i64,
    pub tx_bytes: i64,
    pub message: String,
}

impl From<&ModemStatusSnapshot> for ModemStatusDto {
    fn from(snapshot: &ModemStatusSnapshot) -> Self {
        Self {
            state: snapshot.state.clone(),
            bound: snapshot.bound,
            ready_for_bluetooth: snapshot.ready_for_bluetooth,
            transport_mode: snapshot.transport_mode.clone(),
            mtu: snapshot.mtu,
            rx_bytes: snapshot.rx_bytes,
            tx_bytes: snapshot.tx_bytes,
            message: snapshot.message.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    pub ok: bool,
    pub version: String,
    pub device_name: String,
    pub service_running: bool,
    pub service_connected: bool,
    pub service_state: String,
    pub service_status_text: String,
    pub has_key: bool,
    pub save_directory: String,
    pub auto_start: bool,
    pub shell_context_menu: bool,
    pub single_broadcast_prefer_lan: bool,
    pub modem: ModemStatusDto,
    pub traffic: TrafficStats,
    pub received_sequence: i64,
    pub send_event_sequence: i64,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct SettingsRequest {
    pub device_name: Option<String>,
    pub save_directory: Option<String>,
    pub auto_start: Option<bool>,
    pub shell_context_menu: Option<bool>,
    pub single_broadcast_prefer_lan: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
struct ImportKeyRequest {
    pub path: Option<String>,
    pub content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
struct ExtractKeyRequest {
    #[serde(alias = "directoryPath", alias = "dir")]
    pub directory: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
struct ModemBindRequest {
    pub pin: Option<String>,
    #[serde(alias = "targetIp")]
    pub target_ip: Option<String>,
    pub target_port: Option<i32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResponse {
    pub ok: bool,
    pub has_update: bool,
    pub current_version: String,
    pub latest_version: Option<String>,
    pub tag_name: Option<String>,
    pub release_name: Option<String>,
    pub release_notes: Option<String>,
    pub html_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size_bytes: i64,
    pub message: String,
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct WebBackend {
    inner: Arc<BackendInner>,
}

struct BackendInner {
    shared_data_dir: String,
    local_data_dir: String,
    exe_path: String,
    version: String,
    apply_system_changes: bool,
    interactive: bool,
    local_modem: Mutex<Option<Arc<ModemShareEngine>>>,
}

impl Drop for BackendInner {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.local_modem.lock() {
            if let Some(engine) = guard.take() {
                engine.dispose();
            }
        }
    }
}

impl WebBackend {
    pub fn production() -> Self {
        let shared_data_dir = SharedDataPaths::default_program_data_dir();
        let local_data_dir = AppConfigStore::default_app_data_dir();
        let exe_path = std::env::current_exe()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let version = format!("v{}", env!("CARGO_PKG_VERSION"));
        Self::new(
            shared_data_dir,
            local_data_dir,
            exe_path,
            version,
            true,
            true,
        )
    }

    pub fn new(
        shared_data_dir: String,
        local_data_dir: String,
        exe_path: String,
        version: String,
        apply_system_changes: bool,
        interactive: bool,
    ) -> Self {
        Self {
            inner: Arc::new(BackendInner {
                shared_data_dir,
                local_data_dir,
                exe_path,
                version,
                apply_system_changes,
                interactive,
                local_modem: Mutex::new(None),
            }),
        }
    }

    pub fn for_test(local_data_dir: String, shared_data_dir: String) -> Self {
        let version = format!("v{}", env!("CARGO_PKG_VERSION"));
        Self::new(
            shared_data_dir,
            local_data_dir,
            String::new(),
            version,
            false,
            false,
        )
    }

    pub fn pick_installer_file(&self) -> Option<String> {
        if !self.inner.apply_system_changes {
            return None;
        }
        dialogs::pick_installer_file()
    }

    fn ipc_path(&self) -> String {
        Path::new(&self.inner.shared_data_dir)
            .join("ipc.json")
            .to_string_lossy()
            .into_owned()
    }

    fn service_status_snapshot(&self) -> Option<ServiceStatusSnapshot> {
        let ipc_path = self.ipc_path();
        let mut request = ServiceIpcRequest {
            command: "status".to_string(),
            ..Default::default()
        };
        let response = ServiceIpcClient::try_send(&ipc_path, &mut request, 500)?;
        if response.ok {
            response.status
        } else {
            None
        }
    }

    fn send_ipc<F>(
        &self,
        command: &str,
        configure: F,
        timeout_ms: i32,
    ) -> Option<ServiceIpcResponse>
    where
        F: FnOnce(&mut ServiceIpcRequest),
    {
        let ipc_path = self.ipc_path();
        let mut request = ServiceIpcRequest {
            command: command.to_string(),
            ..Default::default()
        };
        configure(&mut request);
        ServiceIpcClient::try_send(&ipc_path, &mut request, timeout_ms)
    }

    fn active_dir_and_status(&self) -> (String, Option<ServiceStatusSnapshot>) {
        match self.service_status_snapshot() {
            Some(snapshot) => (self.inner.shared_data_dir.clone(), Some(snapshot)),
            None => (self.inner.local_data_dir.clone(), None),
        }
    }

    /// Best-effort modem status query with a short timeout (used by the tray
    /// context menu before it pops up).
    pub fn modem_status_with_timeout(&self, timeout_ms: i32) -> ModemStatusDto {
        let local_engine = self
            .inner
            .local_modem
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().cloned());
        if let Some(engine) = local_engine {
            return ModemStatusDto::from(&engine.get_snapshot());
        }
        let ipc_path = self.ipc_path();
        let mut request = ServiceIpcRequest {
            command: "status".to_string(),
            ..Default::default()
        };
        let Some(response) = ServiceIpcClient::try_send(&ipc_path, &mut request, timeout_ms)
        else {
            return ModemStatusDto::default();
        };
        if !response.ok {
            return ModemStatusDto::default();
        }
        response
            .status
            .as_ref()
            .and_then(|snapshot| snapshot.modem.as_ref())
            .map(ModemStatusDto::from)
            .unwrap_or_default()
    }

    fn query_service_state(&self) -> String {
        if !self.inner.apply_system_changes {
            return "unknown".to_string();
        }
        match ServiceInstaller::query_state() {
            Ok(ServiceState::NotInstalled) => "not_installed".to_string(),
            Ok(ServiceState::Stopped) => "stopped".to_string(),
            Ok(ServiceState::Running) => "running".to_string(),
            Ok(ServiceState::StartPending) => "start_pending".to_string(),
            Ok(ServiceState::StopPending) => "stop_pending".to_string(),
            Err(_) => "unknown".to_string(),
        }
    }

    pub fn build_status(&self) -> StatusResponse {
        let (active_dir, snapshot) = self.active_dir_and_status();
        let store = AppConfigStore::new(Some(&active_dir));
        let config = store.load();

        let installed_state = self.query_service_state();
        let service_connected = snapshot.is_some();

        let mut service_state = installed_state;
        if service_connected && service_state != "running" && service_state != "start_pending"
        {
            service_state = "running".to_string();
        }

        let service_running = service_connected
            || service_state == "running"
            || service_state == "start_pending";

        let mut device_name = config.device_name.clone();
        let mut save_directory = config.save_directory.clone();
        let mut has_key = local_has_usable_key(&active_dir, &config);
        let mut service_status_text = "本地模式（后台服务未运行）".to_string();
        let mut received_sequence = 0i64;
        let mut send_event_sequence = 0i64;
        let mut modem = ModemStatusDto::default();

        if let Some(snapshot) = snapshot.as_ref() {
            if !snapshot.device_name.trim().is_empty() {
                device_name = snapshot.device_name.clone();
            }
            if !snapshot.save_directory.trim().is_empty() {
                save_directory = snapshot.save_directory.clone();
            }
            has_key = snapshot.has_key || has_key;
            if !snapshot.status_text.trim().is_empty() {
                service_status_text = snapshot.status_text.clone();
            } else {
                service_status_text = "后台服务运行中".to_string();
            }
            received_sequence = snapshot.received_sequence;
            send_event_sequence = snapshot.send_event_sequence;
            if let Some(modem_snapshot) = snapshot.modem.as_ref() {
                modem = ModemStatusDto::from(modem_snapshot);
            }
        }

        let traffic = TrafficStats::new(modem.rx_bytes, modem.tx_bytes);

        StatusResponse {
            ok: true,
            version: self.inner.version.clone(),
            device_name,
            service_running,
            service_connected,
            service_state,
            service_status_text,
            has_key,
            save_directory,
            auto_start: config.auto_start,
            shell_context_menu: config.shell_context_menu,
            single_broadcast_prefer_lan: config.single_broadcast_prefer_lan,
            modem,
            traffic,
            received_sequence,
            send_event_sequence,
            source: if service_connected {
                "service".to_string()
            } else {
                "local".to_string()
            },
        }
    }

    fn ensure_local_modem(&self, data_dir: &str) -> Result<Arc<ModemShareEngine>, String> {
        let mut guard = self
            .inner
            .local_modem
            .lock()
            .map_err(|_| "modem_lock_failed".to_string())?;
        if let Some(engine) = guard.as_ref() {
            return Ok(Arc::clone(engine));
        }
        let trust_path = Path::new(data_dir).join("modem_trust.json");
        if let Some(parent) = trust_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let engine = ModemShareEngine::new(&trust_path.to_string_lossy(), None)
            .map_err(|e| e.message())?;
        let engine = Arc::new(engine);
        *guard = Some(Arc::clone(&engine));
        Ok(engine)
    }

    fn local_device_name(&self, data_dir: &str) -> String {
        let store = AppConfigStore::new(Some(data_dir));
        let config = store.load();
        let raw = if config.device_name.trim().is_empty() {
            std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Fenxiang".to_string())
        } else {
            config.device_name.clone()
        };
        AppConfig::sanitize_device_name(&raw, MAX_DEVICE_NAME_UTF8_BYTES)
    }
}

fn local_has_usable_key(data_dir: &str, config: &AppConfig) -> bool {
    if let Some(path) = config.auth3_key_path.as_deref() {
        if !path.trim().is_empty() && Path::new(path).is_file() {
            return true;
        }
    }
    Path::new(data_dir).join("auth").join("share.key").is_file()
}

// ---------------------------------------------------------------------------
// API dispatch
// ---------------------------------------------------------------------------

pub async fn deliver_files(backend: &WebBackend, files: Vec<String>) -> Result<String, String> {
    let cleaned: Vec<String> = files
        .into_iter()
        .map(|path| path.trim().to_string())
        .filter(|path| !path.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err("没有可发送的文件。".to_string());
    }

    if let Some(response) = backend.send_ipc(
        "enqueue_send",
        |request| request.files = Some(cleaned.clone()),
        1500,
    ) {
        if response.ok {
            return Ok(format!("已提交 {} 个文件到发送队列。", cleaned.len()));
        }
    }

    let (active_dir, _) = backend.active_dir_and_status();
    let store = AppConfigStore::new(Some(&active_dir));
    let config = store.load();
    let engine = ShareSendEngine::new(Some(&active_dir));
    let ct = CancellationToken::new();
    match LocalSendFuture(Box::pin(engine.send_files_async(
        &config, &cleaned, None, None, &ct,
    )))
    .await
    {
        Ok(result) if result.ok => Ok(format!("发送成功：{} 个文件。", result.file_count)),
        Ok(result) => Err(result
            .error_code
            .unwrap_or_else(|| "send_failed".to_string())),
        Err(error) => Err(error.message()),
    }
}

async fn handle_api(backend: &WebBackend, request: &HttpRequest) -> HttpResponse {
    let method = request.method.as_str();
    let path = request.path.as_str();
    match (method, path) {
        ("GET", "/api/status") => {
            let status = backend.build_status();
            HttpResponse::json_value(200, &serde_json::to_value(status).unwrap_or(json!({})))
        }
        ("POST", "/api/settings") => handle_settings(backend, &request.body).await,
        ("POST", "/api/open-receive-dir") => handle_open_receive_dir(backend).await,
        ("POST", "/api/pick-folder") => handle_pick_folder(backend).await,
        ("POST", "/api/pick-installer") => handle_pick_installer(backend).await,
        ("POST", "/api/send-files") => handle_send_files(backend).await,
        ("POST", "/api/import-key") => handle_import_key(backend, &request.body).await,
        ("POST", "/api/extract-key") => handle_extract_key(backend, &request.body).await,
        ("POST", "/api/service/install") => handle_service_action(backend, "install").await,
        ("POST", "/api/service/start") => handle_service_action(backend, "start").await,
        ("POST", "/api/service/stop") => handle_service_action(backend, "stop").await,
        ("POST", "/api/service/uninstall") => handle_service_action(backend, "uninstall").await,
        ("POST", "/api/modem/bind") => handle_modem_action(backend, "bind", &request.body).await,
        ("POST", "/api/modem/connect") => {
            handle_modem_action(backend, "connect", &request.body).await
        }
        ("POST", "/api/modem/disconnect") => {
            handle_modem_action(backend, "disconnect", &request.body).await
        }
        ("POST", "/api/modem/unbind") => handle_modem_action(backend, "unbind", &request.body).await,
        ("POST", "/api/logs/clear") => handle_clear_logs(backend),
        ("GET", "/api/update/check") => handle_update_check().await,
        _ => json_error(404, "not_found"),
    }
}

async fn handle_settings(backend: &WebBackend, body: &[u8]) -> HttpResponse {
    let request: SettingsRequest = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return json_error(400, "invalid_json"),
    };

    let (active_dir, snapshot) = backend.active_dir_and_status();
    let store = AppConfigStore::new(Some(&active_dir));
    let mut config = store.load();

    if let Some(device_name) = request.device_name.as_deref() {
        config.device_name =
            AppConfig::sanitize_device_name(device_name, MAX_DEVICE_NAME_UTF8_BYTES);
    }
    if let Some(save_directory) = request.save_directory.as_deref() {
        let trimmed = save_directory.trim();
        if trimmed.is_empty() {
            return json_error(400, "invalid_save_directory");
        }
        config.save_directory = trimmed.to_string();
    }
    if let Some(auto_start) = request.auto_start {
        config.auto_start = auto_start;
    }
    if let Some(shell_context_menu) = request.shell_context_menu {
        config.shell_context_menu = shell_context_menu;
    }
    if let Some(single_broadcast) = request.single_broadcast_prefer_lan {
        config.single_broadcast_prefer_lan = single_broadcast;
    }

    if let Err(error) = store.save(&mut config) {
        return json_error(500, &format!("save_failed: {}", error));
    }

    let mut warnings: Vec<String> = Vec::new();
    if backend.inner.apply_system_changes {
        let exe_path = backend.inner.exe_path.as_str();
        if request.auto_start.is_some() {
            if let Err(error) = AutoStartManager::create_windows().apply(
                config.auto_start,
                exe_path,
            ) {
                warnings.push(format!("自启设置未应用：{}", error));
            }
        }
        if request.shell_context_menu.is_some() {
            if let Err(error) = ContextMenuManager::create_windows().apply(
                config.shell_context_menu,
                exe_path,
            ) {
                warnings.push(format!("右键菜单设置未应用：{}", error));
            }
        }
    }

    if snapshot.is_some() {
        match backend.send_ipc("reload", |_| {}, 3000) {
            Some(response) if response.ok => {}
            _ => warnings.push("配置已保存，但后台服务重载可能尚未完成。".to_string()),
        }
    }

    HttpResponse::json_value(
        200,
        &json!({
            "ok": true,
            "message": "设置已保存。",
            "deviceName": config.device_name,
            "saveDirectory": config.save_directory,
            "autoStart": config.auto_start,
            "shellContextMenu": config.shell_context_menu,
            "singleBroadcastPreferLan": config.single_broadcast_prefer_lan,
            "warnings": warnings,
        }),
    )
}

async fn handle_open_receive_dir(backend: &WebBackend) -> HttpResponse {
    let (active_dir, _) = backend.active_dir_and_status();
    let store = AppConfigStore::new(Some(&active_dir));
    let config = store.load();
    let directory = if config.save_directory.trim().is_empty() {
        AppConfig::default_save_directory()
    } else {
        config.save_directory.clone()
    };
    if let Err(error) = fs::create_dir_all(&directory) {
        return json_error(500, &format!("create_directory_failed: {}", error));
    }
    if backend.inner.apply_system_changes && !dialogs::open_directory(&directory) {
        return json_error(500, "open_directory_failed");
    }
    HttpResponse::json_value(
        200,
        &json!({
            "ok": true,
            "path": directory,
            "message": "已打开接收文件夹。",
        }),
    )
}

async fn handle_pick_folder(backend: &WebBackend) -> HttpResponse {
    if !backend.inner.interactive {
        return json_error(503, "dialogs_disabled");
    }
    let selected = tokio::task::spawn_blocking(dialogs::pick_folder)
        .await
        .unwrap_or(None);
    match selected {
        Some(path) => HttpResponse::json_value(
            200,
            &json!({
                "ok": true,
                "cancelled": false,
                "path": path,
            }),
        ),
        None => HttpResponse::json_value(
            200,
            &json!({
                "ok": true,
                "cancelled": true,
                "path": Value::Null,
            }),
        ),
    }
}

async fn handle_pick_installer(backend: &WebBackend) -> HttpResponse {
    if !backend.inner.apply_system_changes {
        return json_error(503, "system_actions_disabled");
    }
    let backend = backend.clone();
    let selected = tokio::task::spawn_blocking(move || backend.pick_installer_file())
        .await
        .unwrap_or(None);
    match selected {
        Some(path) => HttpResponse::json_value(
            200,
            &json!({
                "ok": true,
                "path": path,
            }),
        ),
        None => HttpResponse::json_value(
            200,
            &json!({
                "ok": false,
                "cancelled": true,
            }),
        ),
    }
}

async fn handle_send_files(backend: &WebBackend) -> HttpResponse {
    if !backend.inner.interactive {
        return json_error(503, "dialogs_disabled");
    }
    let files = tokio::task::spawn_blocking(dialogs::pick_files)
        .await
        .unwrap_or_default();
    if files.is_empty() {
        return HttpResponse::json_value(
            200,
            &json!({
                "ok": true,
                "cancelled": true,
                "files": [],
                "message": "已取消发送。",
            }),
        );
    }
    match deliver_files(backend, files.clone()).await {
        Ok(message) => HttpResponse::json_value(
            200,
            &json!({
                "ok": true,
                "cancelled": false,
                "files": files,
                "message": message,
            }),
        ),
        Err(error) => HttpResponse::json_value(
            200,
            &json!({
                "ok": false,
                "cancelled": false,
                "files": files,
                "error": error,
                "message": format!("发送失败：{}", error),
            }),
        ),
    }
}

fn import_key_content(content: &str, data_dir: &str) -> Result<String, String> {
    if content.trim().is_empty() {
        return Err("key_content_empty".to_string());
    }
    let temp_path = std::env::temp_dir().join(format!(
        "fenxiang-key-{}.key",
        generate_token()
    ));
    if let Err(error) = fs::write(&temp_path, content.as_bytes()) {
        return Err(error.to_string());
    }
    let source = temp_path.to_string_lossy().into_owned();
    let result = AuthKeyLoader::import_key_file(&source, Some(data_dir))
        .map_err(|error| error.to_string());
    let _ = fs::remove_file(&temp_path);
    result
}

fn save_imported_key(backend: &WebBackend, data_dir: &str, key_path: &str) -> Result<(), String> {
    let store = AppConfigStore::new(Some(data_dir));
    let mut config = store.load();
    config.auth3_key_path = Some(key_path.to_string());
    store.save(&mut config).map_err(|error| error.to_string())?;
    let _ = backend.send_ipc("reload", |_| {}, 2000);
    Ok(())
}

async fn handle_import_key(backend: &WebBackend, body: &[u8]) -> HttpResponse {
    if !backend.inner.apply_system_changes {
        return json_error(503, "system_actions_disabled");
    }
    let request: ImportKeyRequest = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return json_error(400, "invalid_json"),
    };
    let (active_dir, _) = backend.active_dir_and_status();
    let import_dir = active_dir.clone();

    let source_path = request
        .path
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string());
    let content = request
        .content
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.to_string());

    if source_path.is_none() && content.is_none() {
        return json_error(400, "missing_key_source");
    }

    let import_result = tokio::task::spawn_blocking(move || -> Result<String, String> {
        if let Some(path) = source_path {
            AuthKeyLoader::import_key_file(&path, Some(&import_dir))
                .map_err(|error| error.to_string())
        } else if let Some(content) = content {
            import_key_content(&content, &import_dir)
        } else {
            Err("missing_key_source".to_string())
        }
    })
    .await
    .unwrap_or_else(|_| Err("internal_error".to_string()));

    match import_result {
        Ok(destination) => {
            if let Err(error) = save_imported_key(backend, &active_dir, &destination) {
                return json_error(500, &format!("save_config_failed: {}", error));
            }
            HttpResponse::json_value(
                200,
                &json!({
                    "ok": true,
                    "keyPath": destination,
                    "message": "密钥导入成功，正在重载后台服务。",
                }),
            )
        }
        Err(error) => json_error(400, &error),
    }
}

async fn handle_extract_key(backend: &WebBackend, body: &[u8]) -> HttpResponse {
    if !backend.inner.apply_system_changes {
        return json_error(503, "system_actions_disabled");
    }
    let request: ExtractKeyRequest = match serde_json::from_slice(body) {
        Ok(value) => value,
        Err(_) => return json_error(400, "invalid_json"),
    };
    let source = request
        .directory
        .or(request.path)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let Some(source) = source else {
        return json_error(400, "missing_directory");
    };

    let (active_dir, _) = backend.active_dir_and_status();
    let import_dir = active_dir.clone();
    let import_result = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let path = Path::new(&source);
        if path.is_dir() {
            LocalKeyExtractor::import_from_directory(&source, Some(&import_dir))
                .map_err(|error| error.to_string())
        } else if !path.exists() {
            Err("所选目录或安装包不存在。".to_string())
        } else {
            let is_key_file = path
                .extension()
                .map(|ext| ext.to_string_lossy().eq_ignore_ascii_case("key"))
                .unwrap_or(false);
            if is_key_file {
                AuthKeyLoader::import_key_file(&source, Some(&import_dir))
                    .map_err(|error| error.to_string())
            } else {
                LocalKeyExtractor::import_from_archive_or_installer(&source, Some(&import_dir))
                    .map_err(|error| error.to_string())
            }
        }
    })
    .await
    .unwrap_or_else(|_| Err("internal_error".to_string()));

    match import_result {
        Ok(destination) => {
            if let Err(error) = save_imported_key(backend, &active_dir, &destination) {
                return json_error(500, &format!("save_config_failed: {}", error));
            }
            HttpResponse::json_value(
                200,
                &json!({
                    "ok": true,
                    "keyPath": destination,
                    "message": "密钥提取并导入成功。",
                }),
            )
        }
        Err(error) => json_error(400, &error),
    }
}

async fn handle_service_action(backend: &WebBackend, action: &'static str) -> HttpResponse {
    if !backend.inner.apply_system_changes {
        return json_error(503, "system_actions_disabled");
    }
    let exe_path = backend.inner.exe_path.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<String, String> {
        match action {
            "install" => ServiceInstaller::install_and_start(&exe_path, false)
                .map(|_| "后台服务已安装并启动。".to_string())
                .map_err(|error| error.to_string()),
            "start" => ServiceInstaller::install_and_start(&exe_path, false)
                .map(|_| "后台服务已启动。".to_string())
                .map_err(|error| error.to_string()),
            "stop" => ServiceInstaller::stop_if_running()
                .map(|_| "后台服务已停止。".to_string())
                .map_err(|error| error.to_string()),
            "uninstall" => ServiceInstaller::stop_and_uninstall()
                .map(|_| "后台服务已卸载。".to_string())
                .map_err(|error| error.to_string()),
            _ => Err("unknown_service_action".to_string()),
        }
    })
    .await
    .unwrap_or_else(|_| Err("internal_error".to_string()));

    match result {
        Ok(message) => HttpResponse::json_value(
            200,
            &json!({ "ok": true, "message": message, "state": backend.query_service_state() }),
        ),
        Err(error) => HttpResponse::json_value(
            200,
            &json!({
                "ok": false,
                "error": error,
                "message": format!("服务操作失败：{}", error),
                "state": backend.query_service_state(),
            }),
        ),
    }
}

fn modem_dto_from_ipc(response: &ServiceIpcResponse) -> ModemStatusDto {
    response
        .modem
        .as_ref()
        .map(ModemStatusDto::from)
        .unwrap_or_default()
}

async fn handle_modem_action(backend: &WebBackend, action: &str, body: &[u8]) -> HttpResponse {
    if !backend.inner.apply_system_changes {
        return json_error(503, "system_actions_disabled");
    }
    let request: ModemBindRequest = if body.is_empty() {
        ModemBindRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => return json_error(400, "invalid_json"),
        }
    };
    let (active_dir, snapshot) = backend.active_dir_and_status();

    if snapshot.is_some() {
        let response = match action {
            "bind" => {
                let pin = request.pin.as_deref().map(str::trim).unwrap_or("");
                if !pin.is_empty() {
                    backend.send_ipc(
                        "modem_bind_pin",
                        |ipc| ipc.modem_pin = Some(pin.to_string()),
                        45000,
                    )
                } else {
                    let target_ip = request.target_ip.clone();
                    let target_port = request.target_port;
                    backend.send_ipc(
                        "modem_bind_start",
                        |ipc| {
                            ipc.modem_target_ip = target_ip;
                            ipc.modem_target_port = target_port;
                        },
                        20000,
                    )
                }
            }
            "connect" => backend.send_ipc("modem_connect", |_| {}, 45000),
            "disconnect" => backend.send_ipc("modem_disconnect", |_| {}, 45000),
            "unbind" => backend.send_ipc("modem_unbind", |_| {}, 15000),
            _ => None,
        };
        let Some(response) = response else {
            return HttpResponse::json_value(
                200,
                &json!({
                    "ok": false,
                    "error": "service_unavailable",
                    "message": "后台服务未响应通信共享请求。",
                    "modem": ModemStatusDto::default(),
                }),
            );
        };
        let modem = modem_dto_from_ipc(&response);
        let message = response
            .modem
            .as_ref()
            .map(|snapshot| snapshot.message.clone())
            .unwrap_or_default();
        return HttpResponse::json_value(
            200,
            &json!({
                "ok": response.ok,
                "error": response.error,
                "modem": modem,
                "message": message,
            }),
        );
    }

    let engine = match backend.ensure_local_modem(&active_dir) {
        Ok(engine) => engine,
        Err(error) => {
            return HttpResponse::json_value(
                200,
                &json!({
                    "ok": false,
                    "error": error,
                    "message": "无法初始化通信共享引擎。",
                    "modem": ModemStatusDto::default(),
                }),
            )
        }
    };
    let ct = CancellationToken::new();
    let outcome = match action {
        "bind" => {
            let pin = request.pin.as_deref().map(str::trim).unwrap_or("");
            if !pin.is_empty() {
                LocalSendFuture(Box::pin(engine.submit_pin_async(pin, &ct))).await
            } else {
                let device_name = backend.local_device_name(&active_dir);
                LocalSendFuture(Box::pin(engine.start_pin_bind_async(
                    request.target_ip.as_deref(),
                    request.target_port.unwrap_or(0),
                    &device_name,
                    &ct,
                )))
                .await
            }
        }
        "connect" => {
            let device_name = backend.local_device_name(&active_dir);
            LocalSendFuture(Box::pin(engine.connect_async(&device_name, true, &ct))).await
        }
        "disconnect" => {
            LocalSendFuture(Box::pin(engine.disconnect_async(None))).await
        }
        "unbind" => LocalSendFuture(Box::pin(engine.unbind_async())).await,
        _ => Err(fenxiang_service::ServiceEngineError::Argument(
            "unknown_modem_action".to_string(),
        )),
    };

    match outcome {
        Ok(snapshot) => {
            let pin_submitted = action == "bind"
                && request
                    .pin
                    .as_deref()
                    .map(str::trim)
                    .map(|pin| !pin.is_empty())
                    .unwrap_or(false);
            let ok = match action {
                "bind" if pin_submitted => snapshot.bound && snapshot.state == "idle",
                "bind" => snapshot.state == "awaiting_pin",
                "connect" => snapshot.state == "connected",
                _ => true,
            };
            let dto = ModemStatusDto::from(&snapshot);
            let message = snapshot.message.clone();
            HttpResponse::json_value(
                200,
                &json!({
                    "ok": ok,
                    "modem": dto,
                    "message": message,
                }),
            )
        }
        Err(error) => HttpResponse::json_value(
            200,
            &json!({
                "ok": false,
                "error": error.message(),
                "message": format!("通信共享操作失败：{}", error.message()),
                "modem": ModemStatusDto::default(),
            }),
        ),
    }
}

pub async fn modem_connect(backend: &WebBackend) -> Result<ModemStatusDto, String> {
    run_modem_connect_or_disconnect(backend, "connect").await
}

pub async fn modem_disconnect(backend: &WebBackend) -> Result<ModemStatusDto, String> {
    run_modem_connect_or_disconnect(backend, "disconnect").await
}

async fn run_modem_connect_or_disconnect(
    backend: &WebBackend,
    action: &str,
) -> Result<ModemStatusDto, String> {
    if !backend.inner.apply_system_changes {
        return Err("system_actions_disabled".to_string());
    }
    let (active_dir, snapshot) = backend.active_dir_and_status();
    if snapshot.is_some() {
        let command = match action {
            "connect" => "modem_connect",
            "disconnect" => "modem_disconnect",
            _ => return Err("unknown_modem_action".to_string()),
        };
        let Some(response) = backend.send_ipc(command, |_| {}, 45000) else {
            return Err("后台服务未响应通信共享请求。".to_string());
        };
        let modem = modem_dto_from_ipc(&response);
        if response.ok {
            return Ok(modem);
        }
        let message = response
            .modem
            .as_ref()
            .map(|snapshot| snapshot.message.trim().to_string())
            .filter(|message| !message.is_empty())
            .or_else(|| response.error.clone())
            .unwrap_or_else(|| "通信共享操作失败。".to_string());
        return Err(message);
    }

    let engine = backend.ensure_local_modem(&active_dir)?;
    let ct = CancellationToken::new();
    let outcome = match action {
        "connect" => {
            let device_name = backend.local_device_name(&active_dir);
            LocalSendFuture(Box::pin(engine.connect_async(&device_name, true, &ct))).await
        }
        "disconnect" => LocalSendFuture(Box::pin(engine.disconnect_async(None))).await,
        _ => return Err("unknown_modem_action".to_string()),
    };
    match outcome {
        Ok(snapshot) => {
            if action == "connect" && snapshot.state != "connected" {
                let message = snapshot.message.trim();
                return Err(if message.is_empty() {
                    format!("通信共享未连接（当前状态：{}）。", snapshot.state)
                } else {
                    message.to_string()
                });
            }
            Ok(ModemStatusDto::from(&snapshot))
        }
        Err(error) => Err(error.message()),
    }
}

fn handle_clear_logs(backend: &WebBackend) -> HttpResponse {
    let _ = backend.send_ipc("clear_log", |_| {}, 1500);
    let mut service_log_cleared = true;
    if let Ok(log_path) = SharedDataPaths::service_log_path(&backend.inner.shared_data_dir) {
        if Path::new(&log_path).exists() && fs::write(&log_path, b"").is_err() {
            service_log_cleared = false;
        }
    }
    let startup_log_cleared = startup_log::clear(None);
    let ok = service_log_cleared && startup_log_cleared;
    HttpResponse::json_value(
        200,
        &json!({
            "ok": ok,
            "serviceLog": service_log_cleared,
            "startupLog": startup_log_cleared,
            "message": if ok { "日志已清理。" } else { "部分日志清理失败，请检查权限。" },
        }),
    )
}

fn update_response_from_result(result: UpdateCheckResult) -> UpdateCheckResponse {
    let error = result.error_message.clone();
    let (has_update, latest_version, tag_name, release_name, release_notes, html_url, asset_name, asset_size_bytes) =
        match result.latest {
            Some(latest) => (
                result.has_update,
                Some(latest.version.to_string()),
                Some(latest.tag_name),
                Some(latest.release_name),
                Some(latest.release_notes),
                Some(latest.html_url),
                Some(latest.asset_name),
                latest.asset_size_bytes,
            ),
            None => (false, None, None, None, None, None, None, 0),
        };
    let message = if let Some(error) = error.as_ref() {
        error.clone()
    } else if has_update {
        format!(
            "发现新版本 {}。",
            latest_version.as_deref().unwrap_or_default()
        )
    } else {
        "当前已是最新版本。".to_string()
    };
    UpdateCheckResponse {
        ok: error.is_none(),
        has_update,
        current_version: result.current_version.to_string(),
        latest_version,
        tag_name,
        release_name,
        release_notes,
        html_url,
        asset_name,
        asset_size_bytes,
        message,
        error,
    }
}

fn perform_update_check() -> UpdateCheckResponse {
    let current = ReleaseUpdateClient::try_parse_semver(Some(env!("CARGO_PKG_VERSION")))
        .unwrap_or_else(|| Version::new(0, 1, 0));
    let client = WinHttpReleaseClient;
    let result = ReleaseUpdateClient::check_latest(
        &client,
        current,
        PublishVariant::Standalone,
        None,
    );
    update_response_from_result(result)
}

async fn handle_update_check() -> HttpResponse {
    let result = tokio::task::spawn_blocking(perform_update_check)
        .await
        .unwrap_or_else(|_| UpdateCheckResponse {
            ok: false,
            has_update: false,
            current_version: env!("CARGO_PKG_VERSION").to_string(),
            latest_version: None,
            tag_name: None,
            release_name: None,
            release_notes: None,
            html_url: None,
            asset_name: None,
            asset_size_bytes: 0,
            message: "检查更新失败。".to_string(),
            error: Some("internal_error".to_string()),
        });
    HttpResponse::json_value(200, &serde_json::to_value(result).unwrap_or(json!({})))
}

// ---------------------------------------------------------------------------
// Minimal WinHTTP client for GitHub release checks
// ---------------------------------------------------------------------------

struct WinHttpReleaseClient;

impl ReleaseHttpClient for WinHttpReleaseClient {
    fn get(
        &self,
        url: &str,
        user_agent: Option<&str>,
        accept: Option<&str>,
    ) -> Result<HttpResponseData, UpdateTransportError> {
        winhttp_get(url, user_agent, accept)
    }
}

#[cfg(windows)]
fn winhttp_get(
    url: &str,
    user_agent: Option<&str>,
    accept: Option<&str>,
) -> Result<HttpResponseData, UpdateTransportError> {
    use windows::core::PCWSTR;
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
        WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE,
        WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };

    struct WinHttpHandle(*mut std::ffi::c_void);
    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let (host, port, path) = parse_https_url(url)?;
    let agent = wide(user_agent.unwrap_or("Fenxiang"));
    let session = unsafe {
        WinHttpOpen(
            PCWSTR(agent.as_ptr()),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        return Err(UpdateTransportError::Network(
            "WinHttpOpen failed".to_string(),
        ));
    }
    let session = WinHttpHandle(session);
    unsafe {
        let _ = WinHttpSetTimeouts(session.0, 5000, 10000, 10000, 20000);
    }

    let host_w = wide(&host);
    let connection = unsafe { WinHttpConnect(session.0, PCWSTR(host_w.as_ptr()), port, 0) };
    if connection.is_null() {
        return Err(UpdateTransportError::Network(
            "WinHttpConnect failed".to_string(),
        ));
    }
    let connection = WinHttpHandle(connection);

    let verb = wide("GET");
    let path_w = wide(&path);
    let request = unsafe {
        WinHttpOpenRequest(
            connection.0,
            PCWSTR(verb.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_OPEN_REQUEST_FLAGS(WINHTTP_FLAG_SECURE.0),
        )
    };
    if request.is_null() {
        return Err(UpdateTransportError::Network(
            "WinHttpOpenRequest failed".to_string(),
        ));
    }
    let request = WinHttpHandle(request);

    let accept_value = accept.unwrap_or("application/json");
    let headers_w = wide(&format!("Accept: {}\r\n", accept_value));
    let headers = &headers_w[..headers_w.len().saturating_sub(1)];
    if let Err(error) =
        unsafe { WinHttpSendRequest(request.0, Some(headers), None, 0, 0, 0) }
    {
        let code = error.code().0 as u32;
        return Err(if code == 0x80072EE2 || code == 0x80072EE7 {
            UpdateTransportError::Timeout
        } else {
            UpdateTransportError::Network(format!("WinHttpSendRequest failed 0x{:08X}", code))
        });
    }
    if unsafe { WinHttpReceiveResponse(request.0, std::ptr::null_mut()) }.is_err() {
        return Err(UpdateTransportError::Network(
            "WinHttpReceiveResponse failed".to_string(),
        ));
    }

    let mut status: u32 = 0;
    let mut status_len: u32 = 4;
    let status_result = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some(&mut status as *mut _ as *mut std::ffi::c_void),
            &mut status_len,
            std::ptr::null_mut(),
        )
    };
    if status_result.is_ok() && status != 200 {
        return Err(UpdateTransportError::Status(status as u16));
    }

    let mut bytes: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let mut read: u32 = 0;
        match unsafe {
            WinHttpReadData(
                request.0,
                buffer.as_mut_ptr() as *mut std::ffi::c_void,
                buffer.len() as u32,
                &mut read,
            )
        } {
            Ok(()) => {}
            Err(_) => {
                return Err(UpdateTransportError::Network(
                    "WinHttpReadData failed".to_string(),
                ))
            }
        }
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..read as usize]);
        if bytes.len() > 16 * 1024 * 1024 {
            return Err(UpdateTransportError::Other(
                "release response too large".to_string(),
            ));
        }
    }
    Ok(HttpResponseData {
        bytes,
        content_length: None,
    })
}

#[cfg(not(windows))]
fn winhttp_get(
    _url: &str,
    _user_agent: Option<&str>,
    _accept: Option<&str>,
) -> Result<HttpResponseData, UpdateTransportError> {
    Err(UpdateTransportError::Other(
        "WinHTTP is only available on Windows".to_string(),
    ))
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), UpdateTransportError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| UpdateTransportError::Other("only https urls are allowed".to_string()))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(UpdateTransportError::Other("missing host".to_string()));
    }
    let (host, port) = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => {
                let host = &authority[1..end];
                let port = authority[end + 1..]
                    .strip_prefix(':')
                    .and_then(|value| value.parse::<u16>().ok())
                    .unwrap_or(443);
                (host.to_string(), port)
            }
            None => return Err(UpdateTransportError::Other("invalid host".to_string())),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| UpdateTransportError::Other("invalid port".to_string()))?,
            ),
            None => (authority.to_string(), 443),
        }
    };
    Ok((host, port, path.to_string()))
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub struct StartedWebUi {
    pub port: u16,
    pub token: String,
    pub url: String,
    task: Option<JoinHandle<()>>,
}

impl StartedWebUi {
    pub fn url_with_fragment(&self, fragment: &str) -> String {
        format!("{}#{}", self.url, fragment)
    }

    pub fn shutdown(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for StartedWebUi {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn start_web_ui(backend: WebBackend) -> io::Result<StartedWebUi> {
    let std_listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
    std_listener.set_nonblocking(true)?;
    let port = std_listener.local_addr()?.port();
    let token = generate_token();
    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
        io::Error::new(
            io::ErrorKind::Other,
            "start_web_ui requires a Tokio runtime",
        )
    })?;
    let listener = TcpListener::from_std(std_listener)?;
    let serve_token = token.clone();
    let task = handle.spawn(async move {
        serve_loop(listener, serve_token, backend).await;
    });
    let url = format!("http://127.0.0.1:{}/", port);
    Ok(StartedWebUi {
        port,
        token,
        url,
        task: Some(task),
    })
}

async fn serve_loop(listener: TcpListener, token: String, backend: WebBackend) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let token = token.clone();
                let backend = backend.clone();
                tokio::spawn(async move {
                    let _ = handle_connection(stream, token, backend).await;
                });
            }
            Err(_) => break,
        }
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    token: String,
    backend: WebBackend,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let request = match read_http_request(&mut stream).await {
        Some(request) => request,
        None => {
            let response = json_error(400, "bad_request");
            stream.write_all(&response.to_bytes()).await?;
            let _ = stream.shutdown().await;
            return Ok(());
        }
    };
    let response = route_request(&backend, &token, request).await;
    stream.write_all(&response.to_bytes()).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buffer: Vec<u8> = Vec::with_capacity(4096);
    loop {
        if let Some(header_end) = find_bytes(&buffer, b"\r\n\r\n") {
            let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
            let content_length = header_text
                .split("\r\n")
                .skip(1)
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if content_length > MAX_BODY_BYTES {
                return None;
            }
            let total = header_end + 4 + content_length;
            while buffer.len() < total {
                let mut chunk = [0u8; 4096];
                let read = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut chunk))
                    .await
                    .ok()?
                    .ok()?;
                if read == 0 {
                    return None;
                }
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
                    return None;
                }
            }
            buffer.truncate(total);
            return parse_http_request(&buffer);
        }

        if buffer.len() > MAX_HEADER_BYTES {
            return None;
        }
        let mut chunk = [0u8; 4096];
        let read = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if read == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

async fn route_request(
    backend: &WebBackend,
    token: &str,
    request: HttpRequest,
) -> HttpResponse {
    if request.path == "/" || request.path == "/index.html" {
        if !request.method.eq_ignore_ascii_case("GET") {
            return json_error(405, "method_not_allowed");
        }
        let html = WEB_UI_HTML.replace("__FENXIANG_TOKEN__", token);
        return HttpResponse::html(html);
    }

    if request.path.starts_with("/api/") {
        if !api_authorized(token, &request) {
            return json_error(403, "forbidden");
        }
        return handle_api(backend, &request).await;
    }

    json_error(404, "not_found")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "fenxiang-webui-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    fn make_request(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
        let mut raw = format!("{} {} HTTP/1.1\r\nHost: 127.0.0.1\r\n", method, target).into_bytes();
        for (name, value) in headers {
            raw.extend_from_slice(format!("{}: {}\r\n", name, value).as_bytes());
        }
        raw.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        raw.extend_from_slice(body);
        parse_http_request(&raw).expect("valid request")
    }

    #[test]
    fn token_is_32_random_bytes_hex_and_unique() {
        let first = generate_token();
        let second = generate_token();
        assert_eq!(first.len(), TOKEN_BYTES * 2);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn http_request_parser_splits_request_line_query_headers_and_body() {
        let body = br#"{"deviceName":"A"}"#;
        let raw = format!(
            "POST /api/settings?x=1&name=hello%20world HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Fenxiang-Token: abc123\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let request = parse_http_request(raw.as_bytes()).expect("request must parse");
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/api/settings");
        assert_eq!(request.target, "/api/settings?x=1&name=hello%20world");
        assert_eq!(request.query_value("x"), Some("1"));
        assert_eq!(request.query_value("name"), Some("hello world"));
        assert_eq!(request.query_value("missing"), None);
        assert_eq!(request.header("x-fenxiang-token"), Some("abc123"));
        assert_eq!(request.body, body);

        assert!(parse_http_request(b"not a request").is_none());
        assert!(parse_http_request(b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nab").is_none());
    }

    #[test]
    fn http_response_serializes_json_with_length_and_status() {
        let response = HttpResponse::json_value(200, &json!({ "ok": true, "value": 42 }));
        let bytes = response.to_bytes();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("Content-Type: application/json; charset=utf-8\r\n"));
        assert!(text.contains(&format!("Content-Length: {}\r\n", response.body.len())));
        assert!(text.contains("Cache-Control: no-store\r\n"));
        let body = response.json_body().expect("json body");
        assert_eq!(body["ok"], json!(true));
        assert_eq!(body["value"], json!(42));
    }

    #[test]
    fn api_json_serialization_uses_camel_case_fields() {
        let status = StatusResponse {
            ok: true,
            version: "v0.1.0".to_string(),
            device_name: "Test PC".to_string(),
            service_running: false,
            service_connected: false,
            service_state: "stopped".to_string(),
            service_status_text: "本地模式".to_string(),
            has_key: false,
            save_directory: "D:\\Receive".to_string(),
            auto_start: true,
            shell_context_menu: false,
            single_broadcast_prefer_lan: true,
            modem: ModemStatusDto {
                state: "idle".to_string(),
                bound: true,
                ready_for_bluetooth: false,
                transport_mode: "none".to_string(),
                mtu: 1500,
                rx_bytes: 1024,
                tx_bytes: 2048,
                message: String::new(),
            },
            traffic: TrafficStats::new(1024, 2048),
            received_sequence: 3,
            send_event_sequence: 4,
            source: "local".to_string(),
        };
        let value = serde_json::to_value(&status).expect("serialize");
        assert_eq!(value["ok"], json!(true));
        assert_eq!(value["deviceName"], json!("Test PC"));
        assert_eq!(value["serviceRunning"], json!(false));
        assert_eq!(value["shellContextMenu"], json!(false));
        assert_eq!(value["singleBroadcastPreferLan"], json!(true));
        assert_eq!(value["modem"]["readyForBluetooth"], json!(false));
        assert_eq!(value["traffic"]["rxDisplay"], json!("1.0 KB"));
        assert_eq!(value["traffic"]["txDisplay"], json!("2.0 KB"));
        assert_eq!(value["receivedSequence"], json!(3));

        let settings: SettingsRequest = serde_json::from_str(
            r#"{"deviceName":"New","saveDirectory":"E:\\Out","autoStart":true,"shellContextMenu":false,"singleBroadcastPreferLan":true}"#,
        )
        .expect("settings json");
        assert_eq!(settings.device_name.as_deref(), Some("New"));
        assert_eq!(settings.auto_start, Some(true));
        assert_eq!(settings.single_broadcast_prefer_lan, Some(true));
    }

    #[test]
    fn update_response_maps_fields_and_messages() {
        let response = update_response_from_result(UpdateCheckResult {
            has_update: false,
            current_version: Version::new(0, 1, 0),
            latest: None,
            error_message: Some("无法连接到更新服务器，请检查网络后重试。".to_string()),
        });
        assert!(!response.ok);
        assert!(!response.has_update);
        assert_eq!(response.current_version, "0.1.0");
        assert_eq!(
            response.error.as_deref(),
            Some("无法连接到更新服务器，请检查网络后重试。")
        );
        let value = serde_json::to_value(&response).expect("serialize update response");
        assert_eq!(value["hasUpdate"], json!(false));
        assert_eq!(value["currentVersion"], json!("0.1.0"));
    }

    #[test]
    fn web_ui_html_is_offline_and_has_no_sensitive_hardcoding() {
        let html = WEB_UI_HTML;
        let lower = html.to_lowercase();
        assert!(lower.contains("<!doctype html>"));
        assert!(lower.contains("lang=\"zh-cn\""));
        for forbidden in [
            "http://",
            "https://",
            "<link",
            "<script src",
            "cdn.",
            "@import",
            "url(",
            "//cdn",
        ] {
            assert!(
                !lower.contains(forbidden),
                "web_ui.html must not contain external reference: {}",
                forbidden
            );
        }
        let home_path = format!("{}{}{}{}", "c:", "\\", "users", "\\");
        let sensitive_patterns = [
            "auth3=",
            "begin private key",
            "begin rsa private key",
            home_path.as_str(),
        ];
        for sensitive in sensitive_patterns {
            assert!(
                !lower.contains(sensitive),
                "web_ui.html must not contain sensitive literal: {}",
                sensitive
            );
        }
    }

    #[tokio::test]
    async fn token_auth_rejects_missing_or_wrong_tokens_and_accepts_valid() {
        let temp_local = unique_temp_dir("auth-local");
        let temp_shared = unique_temp_dir("auth-shared");
        fs::create_dir_all(&temp_local).unwrap();
        let backend = WebBackend::for_test(
            temp_local.to_string_lossy().into_owned(),
            temp_shared.to_string_lossy().into_owned(),
        );
        let token = generate_token();

        let root = make_request("GET", "/", &[], b"");
        let response = route_request(&backend, &token, root).await;
        assert_eq!(response.status, 200);
        assert!(response.content_type.starts_with("text/html"));
        let html = String::from_utf8(response.body).expect("utf8 html");
        assert!(html.contains(&format!(
            "<meta name=\"fenxiang-token\" content=\"{}\">",
            token
        )));
        assert!(!html.contains("__FENXIANG_TOKEN__"));

        let index = make_request("GET", "/index.html", &[], b"");
        let response = route_request(&backend, &token, index).await;
        assert_eq!(response.status, 200);
        assert!(response.content_type.starts_with("text/html"));
        assert!(String::from_utf8(response.body)
            .expect("utf8 html")
            .contains(&token));

        let missing_api = make_request("GET", "/api/status", &[], b"");
        assert_eq!(
            route_request(&backend, &token, missing_api).await.status,
            403
        );
        let wrong_api = make_request(
            "GET",
            "/api/status",
            &[(TOKEN_HEADER_NAME, "not-the-token")],
            b"",
        );
        assert_eq!(
            route_request(&backend, &token, wrong_api).await.status,
            403
        );
        let valid_api = make_request(
            "GET",
            "/api/status",
            &[(TOKEN_HEADER_NAME, &token)],
            b"",
        );
        let response = route_request(&backend, &token, valid_api).await;
        assert_eq!(response.status, 200);
        let body = response.json_body().expect("status json");
        assert_eq!(body["ok"], json!(true));
        assert_eq!(body["source"], json!("local"));
        assert!(body["version"].as_str().unwrap_or_default().starts_with('v'));
        assert!(body["traffic"]["rxDisplay"].is_string());

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn settings_api_updates_temp_config_without_touching_system() {
        let temp_local = unique_temp_dir("settings-local");
        let temp_shared = unique_temp_dir("settings-shared");
        fs::create_dir_all(&temp_local).unwrap();
        let backend = WebBackend::for_test(
            temp_local.to_string_lossy().into_owned(),
            temp_shared.to_string_lossy().into_owned(),
        );
        let token = generate_token();
        let save_dir = temp_local.join("Incoming");
        let body = serde_json::to_vec(&json!({
            "deviceName": "  Web   PC  ",
            "saveDirectory": save_dir.to_string_lossy(),
            "autoStart": true,
            "shellContextMenu": false,
            "singleBroadcastPreferLan": true,
        }))
        .unwrap();
        let request = make_request(
            "POST",
            "/api/settings",
            &[(TOKEN_HEADER_NAME, &token)],
            &body,
        );
        let response = route_request(&backend, &token, request).await;
        assert_eq!(response.status, 200);
        let value = response.json_body().unwrap();
        assert_eq!(value["ok"], json!(true));
        assert_eq!(value["deviceName"], json!("Web PC"));
        assert_eq!(value["autoStart"], json!(true));
        assert_eq!(value["shellContextMenu"], json!(false));
        assert_eq!(value["singleBroadcastPreferLan"], json!(true));

        let saved = AppConfigStore::new(Some(&temp_local.to_string_lossy())).load();
        assert_eq!(saved.device_name, "Web PC");
        assert_eq!(saved.save_directory, save_dir.to_string_lossy());
        assert!(saved.auto_start);
        assert!(!saved.shell_context_menu);
        assert!(saved.single_broadcast_prefer_lan);

        let status = backend.build_status();
        assert_eq!(status.device_name, "Web PC");
        assert_eq!(status.save_directory, save_dir.to_string_lossy());
        assert!(status.auto_start);
        assert!(!status.shell_context_menu);

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn loopback_server_serves_html_and_status_after_token_check() {
        let temp_local = unique_temp_dir("server-local");
        let temp_shared = unique_temp_dir("server-shared");
        fs::create_dir_all(&temp_local).unwrap();
        let backend = WebBackend::for_test(
            temp_local.to_string_lossy().into_owned(),
            temp_shared.to_string_lossy().into_owned(),
        );
        let started = start_web_ui(backend).expect("bind loopback");
        assert_eq!(started.url, format!("http://127.0.0.1:{}/", started.port));
        let addr = SocketAddr::from(([127, 0, 0, 1], started.port));

        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("text/html"));
        assert!(text.contains("Cache-Control: no-store\r\n"));
        assert!(text.contains(&format!(
            "<meta name=\"fenxiang-token\" content=\"{}\">",
            started.token
        )));
        assert!(!text.contains("__FENXIANG_TOKEN__"));

        let mut stream = TcpStream::connect(addr).await.expect("connect");
        stream
            .write_all(
                format!(
                    "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Fenxiang-Token: {}\r\nConnection: close\r\n\r\n",
                    started.token
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("\"ok\":true"));

        drop(started);
        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn pick_installer_route_requires_token_and_system_actions() {
        let temp_local = unique_temp_dir("installer-local");
        let temp_shared = unique_temp_dir("installer-shared");
        fs::create_dir_all(&temp_local).unwrap();
        let backend = WebBackend::for_test(
            temp_local.to_string_lossy().into_owned(),
            temp_shared.to_string_lossy().into_owned(),
        );
        let token = generate_token();

        assert!(backend.pick_installer_file().is_none());

        let unauthorized = make_request("POST", "/api/pick-installer", &[], b"");
        assert_eq!(
            route_request(&backend, &token, unauthorized).await.status,
            403
        );

        let authorized = make_request(
            "POST",
            "/api/pick-installer",
            &[(TOKEN_HEADER_NAME, &token)],
            b"",
        );
        let response = route_request(&backend, &token, authorized).await;
        assert_eq!(response.status, 503);
        let body = response.json_body().expect("json body");
        assert_eq!(body["ok"], json!(false));
        assert_eq!(body["error"], json!("system_actions_disabled"));

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }
}
