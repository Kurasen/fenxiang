//! Business backend for the Fenxiang tray and native Win32 settings window.
//!
//! All configuration access, key import/extraction, service management,
//! communication-sharing (modem) actions, log clearing, update checks and
//! file delivery live here. There is no HTTP server, token or browser
//! dependency: the native UI and tray call these methods directly.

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
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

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

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buffer);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes * 2);
    for byte in buffer {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Data model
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

impl Default for StatusResponse {
    fn default() -> Self {
        Self {
            ok: true,
            version: String::new(),
            device_name: String::new(),
            service_running: false,
            service_connected: false,
            service_state: "unknown".to_string(),
            service_status_text: String::new(),
            has_key: false,
            save_directory: String::new(),
            auto_start: false,
            shell_context_menu: false,
            single_broadcast_prefer_lan: false,
            modem: ModemStatusDto::default(),
            traffic: TrafficStats::new(0, 0),
            received_sequence: 0,
            send_event_sequence: 0,
            source: "local".to_string(),
        }
    }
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
pub struct SettingsSaveResult {
    pub message: String,
    pub warnings: Vec<String>,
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModemActionResult {
    pub ok: bool,
    pub modem: ModemStatusDto,
    pub message: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClearLogsResult {
    pub ok: bool,
    pub service_log: bool,
    pub startup_log: bool,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Backend
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct AppBackend {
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
    startup_log_path: Option<String>,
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

impl AppBackend {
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
                startup_log_path: None,
            }),
        }
    }

    pub fn for_test(local_data_dir: String, shared_data_dir: String) -> Self {
        let version = format!("v{}", env!("CARGO_PKG_VERSION"));
        let startup_log_path = Path::new(&local_data_dir)
            .join("startup.log")
            .to_string_lossy()
            .into_owned();
        Self {
            inner: Arc::new(BackendInner {
                shared_data_dir,
                local_data_dir,
                exe_path: String::new(),
                version,
                apply_system_changes: false,
                interactive: false,
                local_modem: Mutex::new(None),
                startup_log_path: Some(startup_log_path),
            }),
        }
    }

    pub fn version(&self) -> &str {
        &self.inner.version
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

    pub fn query_service_state(&self) -> String {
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

    // -----------------------------------------------------------------------
    // Settings / folders
    // -----------------------------------------------------------------------

    pub async fn save_settings(
        &self,
        request: SettingsRequest,
    ) -> Result<SettingsSaveResult, String> {
        let (active_dir, snapshot) = self.active_dir_and_status();
        let store = AppConfigStore::new(Some(&active_dir));
        let mut config = store.load();

        if let Some(device_name) = request.device_name.as_deref() {
            config.device_name =
                AppConfig::sanitize_device_name(device_name, MAX_DEVICE_NAME_UTF8_BYTES);
        }
        if let Some(save_directory) = request.save_directory.as_deref() {
            let trimmed = save_directory.trim();
            if trimmed.is_empty() {
                return Err("invalid_save_directory".to_string());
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
            return Err(format!("save_failed: {}", error));
        }

        let mut warnings: Vec<String> = Vec::new();
        if self.inner.apply_system_changes {
            let exe_path = self.inner.exe_path.as_str();
            if request.auto_start.is_some() {
                if let Err(error) =
                    AutoStartManager::create_windows().apply(config.auto_start, exe_path)
                {
                    warnings.push(format!("自启设置未应用：{}", error));
                }
            }
            if request.shell_context_menu.is_some() {
                if let Err(error) =
                    ContextMenuManager::create_windows().apply(config.shell_context_menu, exe_path)
                {
                    warnings.push(format!("右键菜单设置未应用：{}", error));
                }
            }
        }

        if snapshot.is_some() {
            match self.send_ipc("reload", |_| {}, 3000) {
                Some(response) if response.ok => {}
                _ => warnings.push("配置已保存，但后台服务重载可能尚未完成。".to_string()),
            }
        }

        let mut message = "设置已保存。".to_string();
        if !warnings.is_empty() {
            message.push(' ');
            message.push_str(&warnings.join(" "));
        }
        Ok(SettingsSaveResult { message, warnings })
    }

    pub async fn open_receive_dir(&self) -> Result<String, String> {
        let (active_dir, _) = self.active_dir_and_status();
        let store = AppConfigStore::new(Some(&active_dir));
        let config = store.load();
        let directory = if config.save_directory.trim().is_empty() {
            AppConfig::default_save_directory()
        } else {
            config.save_directory.clone()
        };
        if let Err(error) = fs::create_dir_all(&directory) {
            return Err(format!("create_directory_failed: {}", error));
        }
        if self.inner.apply_system_changes && !dialogs::open_directory(&directory) {
            return Err("open_directory_failed".to_string());
        }
        Ok("已打开接收文件夹。".to_string())
    }

    pub async fn pick_folder(&self) -> Option<String> {
        if !self.inner.interactive {
            return None;
        }
        tokio::task::spawn_blocking(dialogs::pick_folder)
            .await
            .unwrap_or(None)
    }

    pub async fn pick_files(&self) -> Vec<String> {
        if !self.inner.interactive {
            return Vec::new();
        }
        tokio::task::spawn_blocking(dialogs::pick_files)
            .await
            .unwrap_or_default()
    }

    pub async fn pick_installer(&self) -> Option<String> {
        if !self.inner.apply_system_changes {
            return None;
        }
        let backend = self.clone();
        tokio::task::spawn_blocking(move || backend.pick_installer_file())
            .await
            .unwrap_or(None)
    }

    // -----------------------------------------------------------------------
    // Key import / extraction
    // -----------------------------------------------------------------------

    fn import_key_content(content: &str, data_dir: &str) -> Result<String, String> {
        if content.trim().is_empty() {
            return Err("key_content_empty".to_string());
        }
        let temp_path =
            std::env::temp_dir().join(format!("fenxiang-key-{}.key", random_hex(16)));
        if let Err(error) = fs::write(&temp_path, content.as_bytes()) {
            return Err(error.to_string());
        }
        let source = temp_path.to_string_lossy().into_owned();
        let result = AuthKeyLoader::import_key_file(&source, Some(data_dir))
            .map_err(|error| error.to_string());
        let _ = fs::remove_file(&temp_path);
        result
    }

    fn save_imported_key(&self, data_dir: &str, key_path: &str) -> Result<(), String> {
        let store = AppConfigStore::new(Some(data_dir));
        let mut config = store.load();
        config.auth3_key_path = Some(key_path.to_string());
        store.save(&mut config).map_err(|error| error.to_string())?;
        let _ = self.send_ipc("reload", |_| {}, 2000);
        Ok(())
    }

    pub async fn import_key(
        &self,
        path: Option<String>,
        content: Option<String>,
    ) -> Result<String, String> {
        if !self.inner.apply_system_changes {
            return Err("system_actions_disabled".to_string());
        }
        let (active_dir, _) = self.active_dir_and_status();
        let import_dir = active_dir.clone();

        let source_path = path
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.to_string());
        let content = content
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(|value| value.to_string());

        if source_path.is_none() && content.is_none() {
            return Err("missing_key_source".to_string());
        }

        let import_result = tokio::task::spawn_blocking(move || -> Result<String, String> {
            if let Some(path) = source_path {
                AuthKeyLoader::import_key_file(&path, Some(&import_dir))
                    .map_err(|error| error.to_string())
            } else if let Some(content) = content {
                Self::import_key_content(&content, &import_dir)
            } else {
                Err("missing_key_source".to_string())
            }
        })
        .await
        .unwrap_or_else(|_| Err("internal_error".to_string()));

        match import_result {
            Ok(destination) => {
                self.save_imported_key(&active_dir, &destination)?;
                Ok("密钥导入成功，正在重载后台服务。".to_string())
            }
            Err(error) => Err(error),
        }
    }

    pub async fn extract_key(&self, source: Option<String>) -> Result<String, String> {
        if !self.inner.apply_system_changes {
            return Err("system_actions_disabled".to_string());
        }
        let source = source
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "missing_directory".to_string())?;

        let (active_dir, _) = self.active_dir_and_status();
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
                self.save_imported_key(&active_dir, &destination)?;
                Ok("密钥提取并导入成功。".to_string())
            }
            Err(error) => Err(error),
        }
    }

    // -----------------------------------------------------------------------
    // Service management
    // -----------------------------------------------------------------------

    pub async fn service_action(&self, action: &'static str) -> Result<String, String> {
        if !self.inner.apply_system_changes {
            return Err("system_actions_disabled".to_string());
        }
        let exe_path = self.inner.exe_path.clone();
        tokio::task::spawn_blocking(move || -> Result<String, String> {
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
        .unwrap_or_else(|_| Err("internal_error".to_string()))
    }

    // -----------------------------------------------------------------------
    // Communication sharing (modem)
    // -----------------------------------------------------------------------

    pub async fn modem_action(
        &self,
        action: &str,
        pin: Option<String>,
        target_ip: Option<String>,
        target_port: Option<i32>,
    ) -> ModemActionResult {
        if !self.inner.apply_system_changes {
            return ModemActionResult {
                ok: false,
                modem: ModemStatusDto::default(),
                message: "当前模式不支持系统操作。".to_string(),
                error: Some("system_actions_disabled".to_string()),
            };
        }
        let pin = pin.map(|value| value.trim().to_string());
        let pin_text = pin.as_deref().unwrap_or("");
        let (active_dir, snapshot) = self.active_dir_and_status();

        if snapshot.is_some() {
            let response = match action {
                "bind" => {
                    if !pin_text.is_empty() {
                        self.send_ipc(
                            "modem_bind_pin",
                            |ipc| ipc.modem_pin = Some(pin_text.to_string()),
                            45000,
                        )
                    } else {
                        let target_ip = target_ip.clone();
                        self.send_ipc(
                            "modem_bind_start",
                            |ipc| {
                                ipc.modem_target_ip = target_ip;
                                ipc.modem_target_port = target_port;
                            },
                            20000,
                        )
                    }
                }
                "connect" => self.send_ipc("modem_connect", |_| {}, 45000),
                "disconnect" => self.send_ipc("modem_disconnect", |_| {}, 45000),
                "unbind" => self.send_ipc("modem_unbind", |_| {}, 15000),
                _ => None,
            };
            let Some(response) = response else {
                return ModemActionResult {
                    ok: false,
                    modem: ModemStatusDto::default(),
                    message: "后台服务未响应通信共享请求。".to_string(),
                    error: Some("service_unavailable".to_string()),
                };
            };
            let modem = modem_dto_from_ipc(&response);
            let message = response
                .modem
                .as_ref()
                .map(|snapshot| snapshot.message.clone())
                .unwrap_or_default();
            return ModemActionResult {
                ok: response.ok,
                modem,
                message,
                error: response.error,
            };
        }

        let engine = match self.ensure_local_modem(&active_dir) {
            Ok(engine) => engine,
            Err(error) => {
                return ModemActionResult {
                    ok: false,
                    modem: ModemStatusDto::default(),
                    message: "无法初始化通信共享引擎。".to_string(),
                    error: Some(error),
                }
            }
        };
        let ct = CancellationToken::new();
        let outcome = match action {
            "bind" => {
                if !pin_text.is_empty() {
                    LocalSendFuture(Box::pin(engine.submit_pin_async(pin_text, &ct))).await
                } else {
                    let device_name = self.local_device_name(&active_dir);
                    LocalSendFuture(Box::pin(engine.start_pin_bind_async(
                        target_ip.as_deref(),
                        target_port.unwrap_or(0),
                        &device_name,
                        &ct,
                    )))
                    .await
                }
            }
            "connect" => {
                let device_name = self.local_device_name(&active_dir);
                LocalSendFuture(Box::pin(engine.connect_async(&device_name, true, &ct))).await
            }
            "disconnect" => LocalSendFuture(Box::pin(engine.disconnect_async(None))).await,
            "unbind" => LocalSendFuture(Box::pin(engine.unbind_async())).await,
            _ => Err(fenxiang_service::ServiceEngineError::Argument(
                "unknown_modem_action".to_string(),
            )),
        };

        match outcome {
            Ok(snapshot) => {
                let pin_submitted = action == "bind" && !pin_text.is_empty();
                let ok = match action {
                    "bind" if pin_submitted => snapshot.bound && snapshot.state == "idle",
                    "bind" => snapshot.state == "awaiting_pin",
                    "connect" => snapshot.state == "connected",
                    _ => true,
                };
                let dto = ModemStatusDto::from(&snapshot);
                let message = snapshot.message.clone();
                ModemActionResult {
                    ok,
                    modem: dto,
                    message,
                    error: None,
                }
            }
            Err(error) => ModemActionResult {
                ok: false,
                modem: ModemStatusDto::default(),
                message: format!("通信共享操作失败：{}", error.message()),
                error: Some(error.message()),
            },
        }
    }

    // -----------------------------------------------------------------------
    // Logs / updates / file delivery
    // -----------------------------------------------------------------------

    pub fn clear_logs(&self) -> ClearLogsResult {
        let _ = self.send_ipc("clear_log", |_| {}, 1500);
        let mut service_log_cleared = true;
        if let Ok(log_path) = SharedDataPaths::service_log_path(&self.inner.shared_data_dir) {
            if Path::new(&log_path).exists() && fs::write(&log_path, b"").is_err() {
                service_log_cleared = false;
            }
        }
        let startup_log_cleared = startup_log::clear(self.inner.startup_log_path.as_deref());
        let ok = service_log_cleared && startup_log_cleared;
        ClearLogsResult {
            ok,
            service_log: service_log_cleared,
            startup_log: startup_log_cleared,
            message: if ok {
                "日志已清理。".to_string()
            } else {
                "部分日志清理失败，请检查权限。".to_string()
            },
        }
    }

    pub async fn update_check(&self) -> UpdateCheckResponse {
        tokio::task::spawn_blocking(perform_update_check)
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
            })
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

fn modem_dto_from_ipc(response: &ServiceIpcResponse) -> ModemStatusDto {
    response
        .modem
        .as_ref()
        .map(ModemStatusDto::from)
        .unwrap_or_default()
}

pub async fn deliver_files(backend: &AppBackend, files: Vec<String>) -> Result<String, String> {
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

pub async fn modem_connect(backend: &AppBackend) -> Result<ModemStatusDto, String> {
    run_modem_connect_or_disconnect(backend, "connect").await
}

pub async fn modem_disconnect(backend: &AppBackend) -> Result<ModemStatusDto, String> {
    run_modem_connect_or_disconnect(backend, "disconnect").await
}

async fn run_modem_connect_or_disconnect(
    backend: &AppBackend,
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

// ---------------------------------------------------------------------------
// Update checking
// ---------------------------------------------------------------------------

fn update_response_from_result(result: UpdateCheckResult) -> UpdateCheckResponse {
    let error = result.error_message.clone();
    let (
        has_update,
        latest_version,
        tag_name,
        release_name,
        release_notes,
        html_url,
        asset_name,
        asset_size_bytes,
    ) = match result.latest {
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
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use fenxiang_core::update::Version;
    use serde_json::json;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "fenxiang-backend-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    fn test_backend(tag: &str) -> (AppBackend, PathBuf, PathBuf) {
        let temp_local = unique_temp_dir(&format!("{}-local", tag));
        let temp_shared = unique_temp_dir(&format!("{}-shared", tag));
        fs::create_dir_all(&temp_local).unwrap();
        fs::create_dir_all(&temp_shared).unwrap();
        let backend = AppBackend::for_test(
            temp_local.to_string_lossy().into_owned(),
            temp_shared.to_string_lossy().into_owned(),
        );
        (backend, temp_local, temp_shared)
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

        let latest = update_response_from_result(UpdateCheckResult {
            has_update: true,
            current_version: Version::new(0, 1, 0),
            latest: Some(fenxiang_core::update::ReleaseUpdateInfo {
                version: Version::new(0, 2, 0),
                tag_name: "v0.2.0".to_string(),
                release_name: "Fenxiang 0.2.0".to_string(),
                release_notes: "notes".to_string(),
                html_url: "https://example.invalid/release".to_string(),
                asset_name: "fenxiang.zip".to_string(),
                asset_download_url: "https://example.invalid/fenxiang.zip".to_string(),
                checksums_download_url: None,
                asset_size_bytes: 123,
            }),
            error_message: None,
        });
        assert!(latest.ok);
        assert!(latest.has_update);
        assert_eq!(latest.latest_version.as_deref(), Some("0.2.0"));
        assert!(latest.message.contains("0.2.0"));
    }

    #[test]
    fn https_url_parser_handles_host_and_port_and_rejects_plain_http() {
        assert_eq!(
            parse_https_url("https://example.com/a/b").unwrap(),
            ("example.com".to_string(), 443, "/a/b".to_string())
        );
        assert_eq!(
            parse_https_url("https://example.com:8443/x").unwrap(),
            ("example.com".to_string(), 8443, "/x".to_string())
        );
        assert!(parse_https_url("http://example.com/").is_err());
    }

    #[tokio::test]
    async fn settings_save_updates_temp_config_without_touching_system() {
        let (backend, temp_local, temp_shared) = test_backend("settings");
        let save_dir = temp_local.join("Incoming");
        let request = SettingsRequest {
            device_name: Some("  Native   PC  ".to_string()),
            save_directory: Some(save_dir.to_string_lossy().into_owned()),
            auto_start: Some(true),
            shell_context_menu: Some(false),
            single_broadcast_prefer_lan: Some(true),
        };
        let result = backend.save_settings(request).await.expect("save ok");
        assert_eq!(result.message, "设置已保存。");
        assert!(result.warnings.is_empty());

        let saved = AppConfigStore::new(Some(&temp_local.to_string_lossy())).load();
        assert_eq!(saved.device_name, "Native PC");
        assert_eq!(saved.save_directory, save_dir.to_string_lossy());
        assert!(saved.auto_start);
        assert!(!saved.shell_context_menu);
        assert!(saved.single_broadcast_prefer_lan);

        let status = backend.build_status();
        assert_eq!(status.device_name, "Native PC");
        assert_eq!(status.save_directory, save_dir.to_string_lossy());
        assert!(status.auto_start);
        assert!(!status.shell_context_menu);
        assert_eq!(status.source, "local");
        assert!(status.version.starts_with('v'));

        let empty_dir = backend
            .save_settings(SettingsRequest {
                save_directory: Some("  ".to_string()),
                ..Default::default()
            })
            .await;
        assert!(empty_dir.is_err());

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn status_reports_local_key_and_traffic_state() {
        let (backend, temp_local, temp_shared) = test_backend("status");
        let status = backend.build_status();
        assert!(status.ok);
        assert!(!status.service_connected);
        assert!(!status.has_key);
        assert!(!status.modem.bound);
        assert_eq!(status.traffic.rx_display, "0 B");

        let auth_dir = temp_local.join("auth");
        fs::create_dir_all(&auth_dir).unwrap();
        fs::write(auth_dir.join("share.key"), b"placeholder").unwrap();
        assert!(backend.build_status().has_key);

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn open_receive_dir_creates_configured_directory_in_test_mode() {
        let (backend, temp_local, temp_shared) = test_backend("open-dir");
        let save_dir = temp_local.join("Receive");
        backend
            .save_settings(SettingsRequest {
                save_directory: Some(save_dir.to_string_lossy().into_owned()),
                ..Default::default()
            })
            .await
            .unwrap();
        let message = backend.open_receive_dir().await.expect("open receive dir");
        assert!(message.contains("打开"));
        assert!(save_dir.is_dir());

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn interactive_dialogs_are_disabled_for_test_backend() {
        let (backend, temp_local, temp_shared) = test_backend("dialogs");
        assert!(backend.pick_installer_file().is_none());
        assert!(backend.pick_installer().await.is_none());
        assert!(backend.pick_folder().await.is_none());
        assert!(backend.pick_files().await.is_empty());
        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn system_actions_are_disabled_in_test_mode() {
        let (backend, temp_local, temp_shared) = test_backend("disabled");

        assert_eq!(
            backend.import_key(None, None).await.unwrap_err(),
            "system_actions_disabled"
        );
        assert_eq!(
            backend.extract_key(None).await.unwrap_err(),
            "system_actions_disabled"
        );
        assert_eq!(
            backend.service_action("install").await.unwrap_err(),
            "system_actions_disabled"
        );
        let modem = backend
            .modem_action("connect", None, None, None)
            .await;
        assert!(!modem.ok);
        assert_eq!(modem.error.as_deref(), Some("system_actions_disabled"));
        assert_eq!(
            modem_connect(&backend).await.unwrap_err(),
            "system_actions_disabled"
        );
        assert_eq!(
            modem_disconnect(&backend).await.unwrap_err(),
            "system_actions_disabled"
        );

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn deliver_files_rejects_empty_batch() {
        let (backend, temp_local, temp_shared) = test_backend("deliver");
        let error = deliver_files(&backend, vec!["".to_string(), "  ".to_string()])
            .await
            .unwrap_err();
        assert!(error.contains("没有可发送"));

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn clear_logs_truncates_temp_service_and_startup_logs() {
        let (backend, temp_local, temp_shared) = test_backend("logs");
        let service_log = SharedDataPaths::service_log_path(&temp_shared.to_string_lossy())
            .expect("service log path");
        fs::write(&service_log, b"service log line").unwrap();
        let startup_log_path = temp_local.join("startup.log");
        fs::write(&startup_log_path, b"startup log line").unwrap();

        let result = backend.clear_logs();
        assert!(result.ok);
        assert!(result.service_log);
        assert!(result.startup_log);
        assert!(result.message.contains("日志已清理"));
        assert_eq!(fs::metadata(&service_log).unwrap().len(), 0);
        assert_eq!(fs::metadata(&startup_log_path).unwrap().len(), 0);

        let _ = fs::remove_dir_all(&temp_local);
        let _ = fs::remove_dir_all(&temp_shared);
    }

    #[tokio::test]
    async fn update_check_failure_fallback_is_well_formed() {
        let failed = UpdateCheckResponse {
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
        };
        assert!(!failed.ok);
        assert_eq!(failed.message, "检查更新失败。");
        assert!(backend_version_is_valid());
    }

    fn backend_version_is_valid() -> bool {
        let (backend, _, _) = test_backend("version");
        backend.version().starts_with('v')
    }

    #[test]
    fn modem_status_dto_maps_snapshot_fields() {
        let snapshot = ModemStatusSnapshot {
            state: "connected".to_string(),
            bound: true,
            ready_for_bluetooth: true,
            transport_mode: "br".to_string(),
            mtu: 1400,
            rx_bytes: 1024,
            tx_bytes: 2048,
            message: "ok".to_string(),
            ..Default::default()
        };
        let dto = ModemStatusDto::from(&snapshot);
        assert_eq!(dto.state, "connected");
        assert!(dto.bound);
        assert!(dto.ready_for_bluetooth);
        assert_eq!(dto.transport_mode, "br");
        assert_eq!(dto.mtu, 1400);
        assert_eq!(dto.rx_bytes, 1024);
        assert_eq!(dto.tx_bytes, 2048);
        assert_eq!(dto.message, "ok");
    }
}
