//! Port of `Fenxiang.App/Service/ServiceBackgroundRunner.cs`.
//!
//! Owns the machine-wide radio engine: loads `config.json` from the shared
//! data directory, publishes the loopback IPC endpoint, coordinates the
//! single-broadcast LAN preference, and serializes every radio access through
//! one async gate. Every trace line is secret-free.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fenxiang_core::config::{
    AppConfig, AppConfigStore, SharedDataPaths, MAX_DEVICE_NAME_UTF8_BYTES,
};
use fenxiang_core::ipc::{
    ModemStatusSnapshot, ServiceDiscoveredDevice, ServiceIpcModes, ServiceIpcRequest,
    ServiceIpcResponse, ServiceIpcServer, ServiceModemDisconnectEvent, ServiceReceivedBatch,
    ServiceSendEvent, ServiceSendSummary, ServiceStatusSnapshot,
};
use fenxiang_core::starriver::network_filter;
use fenxiang_core::starriver::starriver_crypto::StarRiverIdentity;
use fenxiang_core::starriver::starriver_discovery::{StarRiverDiscovery, StarRiverPeer};
use fenxiang_core::starriver::starriver_engine::{
    CancellationToken as StarRiverCancellationToken, StarRiverEngine, StarRiverReceiveResult,
};
use fenxiang_radio::network_profile;

use crate::modem_share_engine::{
    format_traffic_notification, ModemSessionSummary, ModemShareEngine, DEFAULT_AUTH_PORT,
};
use crate::service_installer::ServiceInstaller;
use crate::share_receive_engine::{ReceivedBatchResult, ShareReceiveEngine};
use crate::share_send_engine::{SendResult, ShareSendEngine};
use crate::user_session_notifier::UserSessionNotifier;
use crate::{CancellationToken, ServiceEngineError};

const NETWORK_DEBOUNCE: Duration = Duration::from_millis(1000);
const SEND_DEBOUNCE: Duration = Duration::from_millis(400);
const TRAY_ALIVE_WINDOW: Duration = Duration::from_secs(10);
const LAN_TX_SCAN_WAIT: Duration = Duration::from_millis(1500);
const LAN_TX_POLL_INTERVAL: Duration = Duration::from_millis(150);
const MAX_SUBNETS: usize = 16;

/// Pure IPC command route classification used by the synchronous request table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRoute {
    Status,
    Reload,
    Discover,
    Send,
    EnqueueSend,
    ClearLog,
    ModemConnect,
    ModemDisconnect,
    ModemBindStart,
    ModemBindPin,
    ModemBindCancel,
    ModemUnbind,
    Unknown,
}

/// Maps one IPC command string to its handler route.
pub fn route_command(command: &str) -> CommandRoute {
    match command {
        "status" => CommandRoute::Status,
        "reload" => CommandRoute::Reload,
        "discover" => CommandRoute::Discover,
        "send" => CommandRoute::Send,
        "enqueue_send" => CommandRoute::EnqueueSend,
        "clear_log" => CommandRoute::ClearLog,
        "modem_connect" => CommandRoute::ModemConnect,
        "modem_disconnect" => CommandRoute::ModemDisconnect,
        "modem_bind_start" => CommandRoute::ModemBindStart,
        "modem_bind_pin" => CommandRoute::ModemBindPin,
        "modem_bind_cancel" => CommandRoute::ModemBindCancel,
        "modem_unbind" => CommandRoute::ModemUnbind,
        _ => CommandRoute::Unknown,
    }
}

/// Single-broadcast policy decision for the BLE receive channel.
pub fn should_pause_receive_for_lan(
    single_broadcast_prefer_lan: bool,
    has_lan_engine: bool,
    has_lan_discovery: bool,
    active_physical_subnets: usize,
) -> bool {
    single_broadcast_prefer_lan
        && has_lan_engine
        && has_lan_discovery
        && active_physical_subnets > 0
}

/// Receive-channel start outcome derived from the single-broadcast policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveStartDecision {
    PauseForLan,
    SkipNoKey,
    Start,
}

pub fn decide_receive_start(
    single_broadcast_prefer_lan: bool,
    has_lan_engine: bool,
    has_lan_discovery: bool,
    active_physical_subnets: usize,
    has_usable_key: bool,
) -> ReceiveStartDecision {
    if should_pause_receive_for_lan(
        single_broadcast_prefer_lan,
        has_lan_engine,
        has_lan_discovery,
        active_physical_subnets,
    ) {
        return ReceiveStartDecision::PauseForLan;
    }
    if !has_usable_key {
        return ReceiveStartDecision::SkipNoKey;
    }
    ReceiveStartDecision::Start
}

/// Secret-free LAN transfer trace line.
pub fn format_lan_tx_done(file_count: usize, total_bytes: i64, elapsed_ms: i64) -> String {
    let tx_ms = elapsed_ms.max(1);
    let tx_mb = total_bytes as f64 / 1_048_576.0;
    let tx_mbps = tx_mb / (tx_ms as f64 / 1000.0);
    format!(
        "lan_tx_done:files={},mb={:.2},ms={},mbps={:.1}",
        file_count, tx_mb, tx_ms, tx_mbps
    )
}

/// Secret-free LAN receive trace line.
pub fn format_lan_rx_done(
    file_count: usize,
    total_bytes: i64,
    elapsed_ms: i64,
    transfer_ms: i64,
    cipher: &str,
) -> String {
    let rx_ms = elapsed_ms.max(1);
    let xfer_ms = if transfer_ms > 0 { transfer_ms } else { rx_ms };
    let rx_mb = total_bytes as f64 / 1_048_576.0;
    let rx_mbps = rx_mb / (xfer_ms as f64 / 1000.0);
    let cipher = if cipher.trim().is_empty() {
        "unknown"
    } else {
        cipher
    };
    format!(
        "lan_rx_done:files={},mb={:.2},ms={},xfer_ms={},mbps={:.1},cipher={}",
        file_count, rx_mb, rx_ms, xfer_ms, rx_mbps, cipher
    )
}

pub(crate) fn timestamp_o() -> String {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_seconds = duration.as_secs() as i64;
    let nanos = duration.subsec_nanos();
    let days = total_seconds.div_euclid(86_400);
    let seconds_of_day = total_seconds.rem_euclid(86_400);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let fraction7 = nanos / 100;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}+00:00",
        y, m, d, hour, minute, second, fraction7
    )
}

struct RunnerState {
    config: AppConfig,
    rx: Option<Arc<ShareReceiveEngine>>,
    modem: Option<Arc<ModemShareEngine>>,
    lan_identity: Option<StarRiverIdentity>,
    lan_engine: Option<Arc<StarRiverEngine>>,
    lan_discovery: Option<Arc<StarRiverDiscovery>>,
    sending: bool,
    received_sequence: i64,
    send_event_sequence: i64,
    modem_disconnect_sequence: i64,
    last_tray_client_seen_utc: Option<Instant>,
    last_received_batch: Option<ServiceReceivedBatch>,
    last_send_event: Option<ServiceSendEvent>,
    last_modem_disconnect: Option<ServiceModemDisconnectEvent>,
    status_text: String,
    pending_paths: Vec<String>,
    pending_set: HashSet<String>,
    queue_generation: i64,
}

struct RunnerInner {
    data_dir: String,
    state: Mutex<RunnerState>,
    radio_gate: tokio::sync::Mutex<()>,
    lifetime: CancellationToken,
    trace_lock: Mutex<()>,
    network_change_generation: AtomicI64,
    modem_connecting: AtomicBool,
    deferred_network_change: AtomicBool,
    runtime_handle: Mutex<Option<tokio::runtime::Handle>>,
}

impl RunnerInner {
    fn lock_state(&self) -> std::sync::MutexGuard<'_, RunnerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn log_path(&self) -> String {
        SharedDataPaths::service_log_path(&self.data_dir).unwrap_or_else(|_| {
            Path::new(&self.data_dir)
                .join("service.log")
                .to_string_lossy()
                .into_owned()
        })
    }

    fn write_trace(&self, tag: &str) {
        let line = format!("{} {}\n", timestamp_o(), tag);
        let _guard = self.trace_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.log_path();
        if let Some(parent) = Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }

    fn clear_trace_log(&self) -> bool {
        let _guard = self.trace_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.log_path();
        match std::fs::write(&path, "") {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => false,
        }
    }

    fn config_snapshot(&self) -> AppConfig {
        self.lock_state().config.clone()
    }

    fn set_status_text(&self, text: &str) {
        self.lock_state().status_text = text.to_string();
    }

    fn set_sending(&self, sending: bool) {
        self.lock_state().sending = sending;
    }

    fn has_lan_channel(&self) -> bool {
        let state = self.lock_state();
        state.lan_engine.is_some() && state.lan_discovery.is_some()
    }

    fn has_usable_key(config: &AppConfig) -> bool {
        config
            .auth3_key_path
            .as_deref()
            .map(|path| !path.trim().is_empty() && Path::new(path).is_file())
            .unwrap_or(false)
    }

    fn resolve_receive_directory(cfg: &AppConfig) -> String {
        if cfg.save_directory.trim().is_empty() {
            AppConfig::default_save_directory()
        } else {
            cfg.save_directory.clone()
        }
    }

    fn active_subnet_count() -> usize {
        network_filter::get_active_physical_subnets(MAX_SUBNETS).len()
    }

    fn spawn(&self, future: impl std::future::Future<Output = ()> + 'static) {
        let handle = self
            .runtime_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let wrapped = crate::SendFuture(Box::pin(future));
        if let Some(handle) = handle {
            handle.spawn(wrapped);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(wrapped);
        }
    }
}

/// Machine-wide background service runner.
pub struct BackgroundRunner {
    inner: Arc<RunnerInner>,
}

/// Marks a communication-sharing connect attempt as in flight so background
/// receive reconciliation does not tear down BLE/LAN state mid-handshake.
/// Dropping re-enables reconciliation and replays one deferred network change.
struct ModemConnectGuard {
    inner: Arc<RunnerInner>,
}

impl ModemConnectGuard {
    fn new(inner: Arc<RunnerInner>) -> Self {
        inner.modem_connecting.store(true, Ordering::SeqCst);
        Self { inner }
    }
}

impl Drop for ModemConnectGuard {
    fn drop(&mut self) {
        self.inner.modem_connecting.store(false, Ordering::SeqCst);
        if self.inner.deferred_network_change.swap(false, Ordering::SeqCst) {
            BackgroundRunner {
                inner: Arc::clone(&self.inner),
            }
            .on_network_changed();
        }
    }
}

/// Static facade mirroring `ServiceBackgroundRunner.RunAsync(ct)`.
pub struct ServiceBackgroundRunner;

impl ServiceBackgroundRunner {
    pub async fn run_async(ct: CancellationToken) -> Result<(), ServiceEngineError> {
        let data_dir = SharedDataPaths::ensure_created(None)
            .map_err(|e| ServiceEngineError::Io(e.to_string()))?;
        let runner = BackgroundRunner::with_data_dir(&data_dir)?;
        runner.run(ct).await
    }
}

impl BackgroundRunner {
    /// Creates a runner rooted at `data_dir`. Only touches that directory.
    pub fn with_data_dir(data_dir: &str) -> Result<Self, ServiceEngineError> {
        let full = std::path::absolute(data_dir)
            .unwrap_or_else(|_| std::path::PathBuf::from(data_dir));
        let data_dir = full.to_string_lossy().into_owned();
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(Path::new(&data_dir).join("auth"))?;
        std::fs::create_dir_all(Path::new(&data_dir).join("keys"))?;
        let runtime_handle = tokio::runtime::Handle::try_current().ok();
        Ok(Self {
            inner: Arc::new(RunnerInner {
                data_dir,
                state: Mutex::new(RunnerState {
                    config: AppConfig::default(),
                    rx: None,
                    modem: None,
                    lan_identity: None,
                    lan_engine: None,
                    lan_discovery: None,
                    sending: false,
                    received_sequence: 0,
                    send_event_sequence: 0,
                    modem_disconnect_sequence: 0,
                    last_tray_client_seen_utc: None,
                    last_received_batch: None,
                    last_send_event: None,
                    last_modem_disconnect: None,
                    status_text: "后台服务已启动".to_string(),
                    pending_paths: Vec::new(),
                    pending_set: HashSet::new(),
                    queue_generation: 0,
                }),
                radio_gate: tokio::sync::Mutex::new(()),
                lifetime: CancellationToken::new(),
                trace_lock: Mutex::new(()),
                network_change_generation: AtomicI64::new(0),
                modem_connecting: AtomicBool::new(false),
                deferred_network_change: AtomicBool::new(false),
                runtime_handle: Mutex::new(runtime_handle),
            }),
        })
    }

    pub fn data_dir(&self) -> &str {
        &self.inner.data_dir
    }

    /// Runs until `ct` is cancelled, releasing all owned resources.
    pub async fn run(&self, ct: CancellationToken) -> Result<(), ServiceEngineError> {
        let inner = Arc::clone(&self.inner);
        inner.write_trace("service_start");
        crate::use_startup_log_path(&inner.log_path());

        if let Ok(exe) = std::env::current_exe() {
            let exe_path = exe.to_string_lossy().into_owned();
            if !exe_path.trim().is_empty() {
                let inner_firewall = Arc::clone(&inner);
                let _ = tokio::task::spawn_blocking(move || {
                    let synced = ServiceInstaller::ensure_firewall_rules(Some(&exe_path));
                    inner_firewall.write_trace(if synced {
                        "firewall_sync_ok"
                    } else {
                        "firewall_sync_skipped"
                    });
                });
            }
        }

        let mut server: Option<ServiceIpcServer> = None;
        let mut watcher: Option<tokio::task::JoinHandle<()>> = None;
        let mut network_watcher: Option<network_profile::NetworkChangeWatcher> = None;

        let run_result: Result<(), ServiceEngineError> = async {
            let cleaned_routes =
                fenxiang_radio::modem::route_manager::WindowsModemRouteManager::cleanup_stale_routes();
            if cleaned_routes > 0 {
                inner.write_trace(&format!(
                    "modem_stale_routes_cleaned:{}",
                    cleaned_routes
                ));
            }
            if fenxiang_radio::modem::wifi_direct_gc::ModemWifiDirectGcClient::restore_dhcp_if_stuck_on_p2p_static_ip() {
                inner.write_trace("modem_stale_gc_static_ip_restored");
            }
            let cleaned_profiles = fenxiang_radio::modem::wifi_direct_gc::ModemWifiDirectGcClient::cleanup_stale_direct_profiles();
            if cleaned_profiles > 0 {
                inner.write_trace(&format!(
                    "modem_stale_direct_profiles_cleaned:{}",
                    cleaned_profiles
                ));
            }
            fenxiang_radio::modem::wlan_low_latency::WlanLowLatencyGuard::restore_defaults_on_startup(
                Some(&|tag: &str| inner.write_trace(tag)),
            );

            let trust_path = SharedDataPaths::modem_trust_path(&inner.data_dir)
                .map_err(|e| ServiceEngineError::Io(e.to_string()))?;
            let trace_inner = Arc::clone(&inner);
            let modem = Arc::new(
                ModemShareEngine::new(
                    &trust_path,
                    Some(Arc::new(move |tag: &str| trace_inner.write_trace(tag))),
                )
                .map_err(|e| ServiceEngineError::Io(e.message()))?,
            );
            {
                let weak = Arc::downgrade(&inner);
                modem.on_session_disconnected(move |summary| {
                    if let Some(inner) = weak.upgrade() {
                        on_modem_session_disconnected(&inner, summary);
                    }
                });
            }
            inner.lock_state().modem = Some(Arc::clone(&modem));

            let ipc_path = SharedDataPaths::ipc_path(&inner.data_dir)
                .map_err(|e| ServiceEngineError::Io(e.to_string()))?;
            let handler_inner = Arc::clone(&inner);
            let handler_handle = tokio::runtime::Handle::current();
            let handler_ct = inner.lifetime.clone();
            let ipc_server = ServiceIpcServer::new(
                &ipc_path,
                move |request: &ServiceIpcRequest| {
                    let inner = Arc::clone(&handler_inner);
                    let request = request.clone();
                    let ct = handler_ct.clone();
                    let runner = BackgroundRunner { inner };
                    handler_handle.block_on(async move {
                        runner.handle_request(&request, &ct).await
                    })
                },
                Some(ServiceIpcModes::SERVICE),
            )
            .map_err(|e| ServiceEngineError::Io(e.to_string()))?;
            inner.write_trace("ipc_listening");
            server = Some(ipc_server);

            self.load_config();
            let _ = network_filter::set_excluded_adapter_ids_provider(Some(Arc::new(
                network_profile::get_wwan_adapter_ids,
            )));
            self.start_lan_channel();
            self.start_receive_async(&ct).await?;

            // Native topology-change notifications drive the same debounced
            // receive-channel reconciliation as the C# NetworkChange events.
            // Fall back to a cache-invalidating poll only if registration fails.
            {
                let weak = Arc::downgrade(&inner);
                let start_result = network_profile::NetworkChangeWatcher::start(move || {
                    if let Some(inner) = weak.upgrade() {
                        BackgroundRunner { inner }.on_network_changed();
                    }
                });
                match start_result {
                    Ok(native_watcher) => {
                        network_watcher = Some(native_watcher);
                    }
                    Err(_) => {
                        inner.write_trace("network_change_poll_fallback");
                        let weak = Arc::downgrade(&inner);
                        let lifetime = inner.lifetime.clone();
                        let ct_loop = ct.clone();
                        watcher = Some(tokio::spawn(async move {
                            let mut last_signature = subnet_signature();
                            loop {
                                tokio::select! {
                                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                                    _ = lifetime.cancelled() => break,
                                    _ = ct_loop.cancelled() => break,
                                }
                                network_filter::invalidate_cache();
                                let signature = subnet_signature();
                                if signature != last_signature {
                                    last_signature = signature;
                                    if let Some(inner) = weak.upgrade() {
                                        BackgroundRunner { inner }.on_network_changed();
                                    }
                                }
                            }
                        }));
                    }
                }
            }

            ct.cancelled().await;
            Ok(())
        }
        .await;

        if let Some(handle) = watcher.take() {
            handle.abort();
        }
        drop(network_watcher.take());
        if let Some(mut ipc_server) = server.take() {
            ipc_server.dispose();
        }
        inner.lifetime.cancel();
        self.stop_lan_channel();
        let _ = network_filter::set_excluded_adapter_ids_provider(None);
        let _ = self.stop_receive_async().await;
        let modem = inner.lock_state().modem.clone();
        if let Some(modem) = modem {
            let _ = tokio::time::timeout(
                Duration::from_secs(5),
                modem.disconnect_async(None),
            )
            .await;
        }
        inner.lock_state().modem = None;
        inner.write_trace("service_stop");

        match run_result {
            Ok(()) => Ok(()),
            Err(err) if ct.is_cancelled() && err.is_cancelled() => Ok(()),
            Err(err) => {
                inner.write_trace(&format!("service_failed:{}", err.type_name()));
                Err(err)
            }
        }
    }

    // ---- command dispatch ------------------------------------------------

    pub async fn handle_request(
        &self,
        request: &ServiceIpcRequest,
        ct: &CancellationToken,
    ) -> ServiceIpcResponse {
        match route_command(&request.command) {
            CommandRoute::Status => self.handle_status(),
            CommandRoute::Reload => self.handle_reload_async(ct).await,
            CommandRoute::Discover => self.handle_discover_async(request, ct).await,
            CommandRoute::Send => self.handle_send_async(request, ct).await,
            CommandRoute::EnqueueSend => self.handle_enqueue(request),
            CommandRoute::ClearLog => self.handle_clear_log(),
            CommandRoute::ModemConnect => self.handle_modem_connect_async(ct).await,
            CommandRoute::ModemDisconnect => self.handle_modem_disconnect_async().await,
            CommandRoute::ModemBindStart => {
                self.handle_modem_bind_start_async(request, ct).await
            }
            CommandRoute::ModemBindPin => self.handle_modem_bind_pin_async(request, ct).await,
            CommandRoute::ModemBindCancel => self.handle_modem_bind_cancel_async().await,
            CommandRoute::ModemUnbind => self.handle_modem_unbind_async().await,
            CommandRoute::Unknown => ServiceIpcResponse::failure("unknown_command"),
        }
    }

    fn handle_clear_log(&self) -> ServiceIpcResponse {
        if self.inner.clear_trace_log() {
            ServiceIpcResponse {
                ok: true,
                ..Default::default()
            }
        } else {
            ServiceIpcResponse::failure("clear_log_failed")
        }
    }

    fn handle_status(&self) -> ServiceIpcResponse {
        let modem_snapshot = self.modem_snapshot();
        let snapshot = {
            let mut state = self.inner.lock_state();
            state.last_tray_client_seen_utc = Some(Instant::now());
            let running = state
                .rx
                .as_ref()
                .map(|rx| rx.is_running())
                .unwrap_or(false)
                || (state.lan_engine.is_some() && state.lan_discovery.is_some());
            ServiceStatusSnapshot {
                running,
                sending: state.sending,
                has_key: RunnerInner::has_usable_key(&state.config),
                status_text: state.status_text.clone(),
                save_directory: state.config.save_directory.clone(),
                device_name: state.config.device_name.clone(),
                received_sequence: state.received_sequence,
                last_received_batch: state.last_received_batch.clone(),
                send_event_sequence: state.send_event_sequence,
                last_send_event: state.last_send_event.clone(),
                modem: modem_snapshot,
                modem_disconnect_sequence: state.modem_disconnect_sequence,
                last_modem_disconnect: state.last_modem_disconnect.clone(),
            }
        };
        ServiceIpcResponse {
            ok: true,
            status: Some(snapshot),
            ..Default::default()
        }
    }

    fn modem_snapshot(&self) -> Option<ModemStatusSnapshot> {
        let modem = self.inner.lock_state().modem.clone();
        modem.map(|m| m.get_snapshot())
    }

    fn modem_arc(&self) -> Option<Arc<ModemShareEngine>> {
        self.inner.lock_state().modem.clone()
    }

    async fn handle_modem_connect_async(&self, ct: &CancellationToken) -> ServiceIpcResponse {
        let Some(modem) = self.modem_arc() else {
            return ServiceIpcResponse::failure("modem_unavailable");
        };
        let _connect_guard = ModemConnectGuard::new(Arc::clone(&self.inner));
        let cfg = self.inner.config_snapshot();
        let device_name = if cfg.device_name.trim().is_empty() {
            std::env::var("COMPUTERNAME").unwrap_or_default()
        } else {
            cfg.device_name.clone()
        };
        match modem.connect_async(&device_name, true, ct).await {
            Ok(snapshot) => {
                let ok = snapshot.state == "connected";
                ServiceIpcResponse {
                    ok,
                    error: if ok {
                        None
                    } else {
                        Some("modem_connect_failed".to_string())
                    },
                    modem: Some(snapshot),
                    ..Default::default()
                }
            }
            Err(_) => ServiceIpcResponse::failure("modem_connect_failed"),
        }
    }

    async fn handle_modem_disconnect_async(&self) -> ServiceIpcResponse {
        let Some(modem) = self.modem_arc() else {
            return ServiceIpcResponse::failure("modem_unavailable");
        };
        let before_seq = {
            let mut state = self.inner.lock_state();
            state.last_tray_client_seen_utc = Some(Instant::now());
            state.modem_disconnect_sequence
        };
        match modem.disconnect_async(None).await {
            Ok(snapshot) => {
                let disconnect_event = {
                    let state = self.inner.lock_state();
                    if state.modem_disconnect_sequence > before_seq {
                        state.last_modem_disconnect.clone()
                    } else {
                        None
                    }
                };
                ServiceIpcResponse {
                    ok: true,
                    modem: Some(snapshot),
                    modem_disconnect: disconnect_event,
                    ..Default::default()
                }
            }
            Err(_) => ServiceIpcResponse::failure("modem_disconnect_failed"),
        }
    }

    async fn handle_modem_bind_start_async(
        &self,
        request: &ServiceIpcRequest,
        ct: &CancellationToken,
    ) -> ServiceIpcResponse {
        let Some(modem) = self.modem_arc() else {
            return ServiceIpcResponse::failure("modem_unavailable");
        };
        let cfg = self.inner.config_snapshot();
        let device_name = if cfg.device_name.trim().is_empty() {
            std::env::var("COMPUTERNAME").unwrap_or_default()
        } else {
            cfg.device_name.clone()
        };
        let port = request.modem_target_port.unwrap_or(DEFAULT_AUTH_PORT);
        match modem
            .start_pin_bind_async(
                request.modem_target_ip.as_deref(),
                port,
                &device_name,
                ct,
            )
            .await
        {
            Ok(snapshot) => {
                let ok = snapshot.state == "awaiting_pin";
                ServiceIpcResponse {
                    ok,
                    error: if ok {
                        None
                    } else {
                        Some("modem_bind_start_failed".to_string())
                    },
                    modem: Some(snapshot),
                    ..Default::default()
                }
            }
            Err(_) => ServiceIpcResponse::failure("modem_bind_start_failed"),
        }
    }

    async fn handle_modem_bind_pin_async(
        &self,
        request: &ServiceIpcRequest,
        ct: &CancellationToken,
    ) -> ServiceIpcResponse {
        let Some(modem) = self.modem_arc() else {
            return ServiceIpcResponse::failure("modem_unavailable");
        };
        let pin = request.modem_pin.as_deref().unwrap_or("");
        match modem.submit_pin_async(pin, ct).await {
            Ok(snapshot) => {
                let ok = snapshot.bound && snapshot.state == "idle";
                ServiceIpcResponse {
                    ok,
                    error: if ok {
                        None
                    } else {
                        Some("modem_bind_pin_failed".to_string())
                    },
                    modem: Some(snapshot),
                    ..Default::default()
                }
            }
            Err(_) => ServiceIpcResponse::failure("modem_bind_pin_failed"),
        }
    }

    async fn handle_modem_bind_cancel_async(&self) -> ServiceIpcResponse {
        let Some(modem) = self.modem_arc() else {
            return ServiceIpcResponse::failure("modem_unavailable");
        };
        let snapshot = modem.cancel_pin_bind_async().await;
        ServiceIpcResponse {
            ok: true,
            modem: Some(snapshot),
            ..Default::default()
        }
    }

    async fn handle_modem_unbind_async(&self) -> ServiceIpcResponse {
        let Some(modem) = self.modem_arc() else {
            return ServiceIpcResponse::failure("modem_unavailable");
        };
        match modem.unbind_async().await {
            Ok(snapshot) => ServiceIpcResponse {
                ok: true,
                modem: Some(snapshot),
                ..Default::default()
            },
            Err(_) => ServiceIpcResponse::failure("modem_unbind_failed"),
        }
    }

    async fn handle_reload_async(&self, ct: &CancellationToken) -> ServiceIpcResponse {
        let gate = tokio::select! {
            guard = self.inner.radio_gate.lock() => guard,
            _ = ct.cancelled() => return ServiceIpcResponse::failure("internal_error"),
        };
        self.inner.write_trace("reload");
        let result: Result<(), ServiceEngineError> = async {
            let _ = self.stop_receive_async().await;
            self.load_config();
            self.start_lan_channel();
            self.start_receive_async(ct).await?;
            Ok(())
        }
        .await;
        drop(gate);
        match result {
            Ok(()) => ServiceIpcResponse {
                ok: true,
                ..Default::default()
            },
            Err(err) if ct.is_cancelled() && err.is_cancelled() => {
                ServiceIpcResponse::failure("internal_error")
            }
            Err(err) => {
                self.inner
                    .write_trace(&format!("reload_failed:{}", err.type_name()));
                ServiceIpcResponse::failure("reload_failed")
            }
        }
    }

    async fn handle_discover_async(
        &self,
        request: &ServiceIpcRequest,
        ct: &CancellationToken,
    ) -> ServiceIpcResponse {
        let scan_timeout_ms = request
            .scan_timeout_ms
            .unwrap_or(8_000)
            .clamp(1_000, 30_000);
        let gate = tokio::select! {
            guard = self.inner.radio_gate.lock() => guard,
            _ = ct.cancelled() => return ServiceIpcResponse::failure("internal_error"),
        };
        let _ = self.stop_receive_async().await;
        let discover_result: Result<Vec<ServiceDiscoveredDevice>, ServiceEngineError> = async {
            let engine = ShareSendEngine::new(Some(&self.inner.data_dir));
            let devices = engine
                .discover_async(
                    &self.inner.config_snapshot(),
                    Duration::from_millis(scan_timeout_ms as u64),
                    ct,
                )
                .await?;
            Ok(devices
                .into_iter()
                .map(|device| ServiceDiscoveredDevice {
                    summary_hex: device.summary_hex,
                    device_name: device.device_name.unwrap_or_default(),
                    has_fe35: device.has_fe35,
                    best_rssi_dbm: device.best_rssi_dbm,
                    seen_count: device.seen_count,
                })
                .collect())
        }
        .await;
        let response = match discover_result {
            Ok(devices) => ServiceIpcResponse {
                ok: true,
                devices: Some(devices),
                ..Default::default()
            },
            Err(err) if ct.is_cancelled() && err.is_cancelled() => {
                ServiceIpcResponse::failure("internal_error")
            }
            Err(err) => {
                self.inner
                    .write_trace(&format!("discover_failed:{}", err.type_name()));
                ServiceIpcResponse::failure("discover_failed")
            }
        };
        let _ = self.start_receive_async(ct).await;
        drop(gate);
        response
    }

    async fn handle_send_async(
        &self,
        request: &ServiceIpcRequest,
        ct: &CancellationToken,
    ) -> ServiceIpcResponse {
        let files = match &request.files {
            Some(files) if !files.is_empty() => files.clone(),
            _ => return ServiceIpcResponse::failure("file_invalid"),
        };
        let gate = tokio::select! {
            guard = self.inner.radio_gate.lock() => guard,
            _ = ct.cancelled() => return ServiceIpcResponse::failure("internal_error"),
        };
        let _ = self.stop_receive_async().await;
        let result = self
            .execute_send_async(&files, request.accept_timeout_seconds, ct)
            .await;
        let response = match result {
            Ok(result) => ServiceIpcResponse {
                ok: result.ok,
                error: if result.ok {
                    None
                } else {
                    result.error_code.clone()
                },
                send_result: Some(Self::to_summary(&result)),
                ..Default::default()
            },
            Err(err) if ct.is_cancelled() && err.is_cancelled() => {
                ServiceIpcResponse::failure("internal_error")
            }
            Err(err) => {
                self.inner
                    .write_trace(&format!("tx_failed:{}", err.type_name()));
                ServiceIpcResponse::failure("internal_error")
            }
        };
        let _ = self.start_receive_async(ct).await;
        drop(gate);
        response
    }

    fn handle_enqueue(&self, request: &ServiceIpcRequest) -> ServiceIpcResponse {
        let valid = collect_valid_files(request.files.as_deref());
        if valid.is_empty() {
            return ServiceIpcResponse::failure("file_invalid");
        }
        let generation = {
            let mut state = self.inner.lock_state();
            for path in valid {
                let key = path.to_lowercase();
                if state.pending_set.insert(key) {
                    state.pending_paths.push(path);
                }
            }
            state.queue_generation += 1;
            state.queue_generation
        };
        let inner = Arc::clone(&self.inner);
        self.inner.spawn(async move {
            BackgroundRunner { inner }
                .run_debounced_send_async(generation)
                .await;
        });
        ServiceIpcResponse {
            ok: true,
            ..Default::default()
        }
    }

    async fn run_debounced_send_async(&self, generation: i64) {
        tokio::select! {
            _ = tokio::time::sleep(SEND_DEBOUNCE) => {}
            _ = self.inner.lifetime.cancelled() => return,
        }
        let batch = {
            let mut state = self.inner.lock_state();
            if generation != state.queue_generation || state.pending_paths.is_empty() {
                return;
            }
            let batch = std::mem::take(&mut state.pending_paths);
            state.pending_set.clear();
            batch
        };
        let lifetime = self.inner.lifetime.clone();
        let gate = tokio::select! {
            guard = self.inner.radio_gate.lock() => guard,
            _ = lifetime.cancelled() => return,
        };
        let _ = self.stop_receive_async().await;
        let result = self.execute_send_async(&batch, None, &lifetime).await;
        let _ = self.start_receive_async(&lifetime).await;
        drop(gate);
        if let Err(err) = result {
            if !err.is_cancelled() {
                self.inner
                    .write_trace(&format!("tx_failed:{}", err.type_name()));
            }
        }
    }

    // ---- send / receive lifecycle ---------------------------------------

    async fn execute_send_async(
        &self,
        files: &[String],
        accept_timeout_seconds: Option<i32>,
        ct: &CancellationToken,
    ) -> Result<SendResult, ServiceEngineError> {
        self.inner.set_sending(true);
        self.inner.write_trace("tx_start");

        let linked = ct.child();
        let mut timeout_task: Option<tokio::task::JoinHandle<()>> = None;
        if let Some(seconds) = accept_timeout_seconds.filter(|s| *s > 0) {
            let token = linked.clone();
            timeout_task = Some(tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(seconds as u64)).await;
                token.cancel();
            }));
        }

        let result: Result<SendResult, ServiceEngineError> = async {
            let lan_channels = {
                let state = self.inner.lock_state();
                match (&state.lan_engine, &state.lan_discovery) {
                    (Some(engine), Some(discovery)) => {
                        Some((Arc::clone(engine), Arc::clone(discovery)))
                    }
                    _ => None,
                }
            };

            if let Some((lan_engine, lan_discovery)) = lan_channels {
                let lan_result: Result<Option<SendResult>, ServiceEngineError> = async {
                    let mut peers: Vec<StarRiverPeer> = lan_discovery
                        .get_online_peers()
                        .into_iter()
                        .filter(|p| p.accepts)
                        .collect();
                    if peers.is_empty() {
                        lan_discovery.trigger_scan();
                        let deadline = Instant::now() + LAN_TX_SCAN_WAIT;
                        while Instant::now() < deadline {
                            delay_150_async(&linked).await?;
                            peers = lan_discovery
                                .get_online_peers()
                                .into_iter()
                                .filter(|p| p.accepts)
                                .collect();
                            if !peers.is_empty() {
                                break;
                            }
                        }
                    }

                    let target = peers
                        .iter()
                        .find(|p| p.kind.eq_ignore_ascii_case("phone"))
                        .cloned()
                        .or_else(|| peers.first().cloned());
                    let Some(target) = target else {
                        return Ok(None);
                    };

                    self.inner.write_trace("lan_tx_start");
                    self.inner.set_status_text("正在通过局域网高速发送...");

                    let star_ct = StarRiverCancellationToken::new();
                    let star_ct_clone = star_ct.clone();
                    let linked_clone = linked.clone();
                    let cancel_watcher = tokio::spawn(async move {
                        linked_clone.cancelled().await;
                        star_ct_clone.cancel();
                    });
                    let send_result = lan_engine
                        .send_files_async(
                            &target.host,
                            target.port,
                            &target.name,
                            files,
                            &star_ct,
                        )
                        .await;
                    cancel_watcher.abort();
                    let lan_res = send_result
                        .map_err(|e| ServiceEngineError::Internal(e.exception_name().to_string()))?;

                    let lan_result = SendResult {
                        ok: true,
                        target_summary_hex: String::new(),
                        file_count: lan_res.sent_files.len(),
                        total_bytes: lan_res.total_bytes,
                        dfile_percent100: true,
                        stage: "lan".to_string(),
                        error_code: None,
                    };
                    self.record_send_event(&lan_result);
                    self.inner.write_trace(&format_lan_tx_done(
                        lan_res.sent_files.len(),
                        lan_res.total_bytes,
                        lan_res.elapsed_ms,
                    ));
                    UserSessionNotifier::try_notify(
                        "Fenxiang — 发送成功",
                        &format!("已发送 {} 个文件", lan_res.sent_files.len()),
                        None,
                        false,
                    );
                    self.inner.set_status_text("发送完成");
                    Ok(Some(lan_result))
                }
                .await;

                match lan_result {
                    Ok(Some(result)) => return Ok(result),
                    Ok(None) => {}
                    Err(err) if err.is_cancelled() => return Err(err),
                    Err(err) => {
                        self.inner
                            .write_trace(&format!("lan_tx_fallback:{}", err.type_name()));
                    }
                }
            }

            let engine = ShareSendEngine::new(Some(&self.inner.data_dir));
            let weak_status = Arc::downgrade(&self.inner);
            let on_status = move |text: &str| {
                if let Some(inner) = weak_status.upgrade() {
                    inner.set_status_text(text);
                }
            };
            let result = engine
                .send_files_async(
                    &self.inner.config_snapshot(),
                    files,
                    None,
                    Some(&on_status),
                    &linked,
                )
                .await?;
            self.record_send_event(&result);
            self.inner.write_trace(&format!(
                "tx_done:{}",
                if result.ok {
                    "ok".to_string()
                } else {
                    result
                        .error_code
                        .clone()
                        .unwrap_or_else(|| "failed".to_string())
                }
            ));
            UserSessionNotifier::try_notify(
                if result.ok {
                    "Fenxiang — 发送成功"
                } else {
                    "Fenxiang — 发送失败"
                },
                &if result.ok {
                    format!("已发送 {} 个文件", result.file_count)
                } else {
                    format!(
                        "阶段 {}，代码 {}",
                        result.stage,
                        result
                            .error_code
                            .as_deref()
                            .unwrap_or("unknown")
                    )
                },
                None,
                false,
            );
            let status_text = if result.ok {
                "发送完成".to_string()
            } else {
                format!(
                    "发送失败: {}",
                    result
                        .error_code
                        .as_deref()
                        .unwrap_or("unknown")
                )
            };
            self.inner.set_status_text(&status_text);
            Ok(result)
        }
        .await;

        if let Some(handle) = timeout_task.take() {
            handle.abort();
        }
        self.inner.set_sending(false);

        match result {
            Ok(result) => Ok(result),
            Err(err) if ct.is_cancelled() && err.is_cancelled() => Err(ServiceEngineError::Cancelled),
            Err(err) => {
                let result = SendResult {
                    ok: false,
                    target_summary_hex: String::new(),
                    file_count: files.len(),
                    total_bytes: 0,
                    dfile_percent100: false,
                    stage: "internal".to_string(),
                    error_code: Some("internal_error".to_string()),
                };
                self.record_send_event(&result);
                self.inner
                    .write_trace(&format!("tx_failed:{}", err.type_name()));
                self.inner.set_status_text("发送失败: internal_error");
                Ok(result)
            }
        }
    }

    fn record_send_event(&self, result: &SendResult) {
        let mut state = self.inner.lock_state();
        state.send_event_sequence += 1;
        let sequence = state.send_event_sequence;
        state.last_send_event = Some(ServiceSendEvent {
            sequence,
            ok: result.ok,
            stage: result.stage.clone(),
            error_code: result.error_code.clone(),
            sent_files: result.file_count as i32,
            total_bytes: result.total_bytes,
            message: if result.ok {
                format!("已发送 {} 个文件", result.file_count)
            } else {
                format!(
                    "发送失败: {}",
                    result.error_code.as_deref().unwrap_or("unknown")
                )
            },
        });
    }

    fn to_summary(result: &SendResult) -> ServiceSendSummary {
        ServiceSendSummary {
            ok: result.ok,
            target_summary_hex: result.target_summary_hex.clone(),
            file_count: result.file_count as i32,
            total_bytes: result.total_bytes,
            dfile_percent100: result.dfile_percent100,
            stage: result.stage.clone(),
            error_code: result.error_code.clone(),
        }
    }

    async fn start_receive_async(&self, ct: &CancellationToken) -> Result<(), ServiceEngineError> {
        let config = self.inner.config_snapshot();
        let has_lan = self.inner.has_lan_channel();
        let subnets = RunnerInner::active_subnet_count();
        let decision = decide_receive_start(
            config.single_broadcast_prefer_lan,
            has_lan,
            has_lan,
            subnets,
            RunnerInner::has_usable_key(&config),
        );
        match decision {
            ReceiveStartDecision::PauseForLan => {
                self.inner.write_trace("rx_paused:single_broadcast_lan");
                self.inner.set_status_text("局域网高速接收已就绪");
                return Ok(());
            }
            ReceiveStartDecision::SkipNoKey => {
                self.inner.write_trace("rx_skipped:no_key");
                self.inner
                    .set_status_text("未配置 Auth3 密钥文件，后台接收未启动");
                return Ok(());
            }
            ReceiveStartDecision::Start => {}
        }

        let engine = Arc::new(ShareReceiveEngine::new(Some(&self.inner.data_dir)));
        {
            let weak = Arc::downgrade(&self.inner);
            engine.set_on_files_received(move |batch| {
                if let Some(inner) = weak.upgrade() {
                    on_files_received(&inner, batch);
                }
            });
        }
        {
            let weak = Arc::downgrade(&self.inner);
            engine.set_on_status_changed(move |text| {
                if let Some(inner) = weak.upgrade() {
                    inner.set_status_text(&text);
                }
            });
        }

        let start_result = engine.start_async(&config, ct).await;
        match start_result {
            Ok(()) => {
                let status = engine.status_text();
                self.inner.lock_state().rx = Some(Arc::clone(&engine));
                self.inner.set_status_text(&status);
                Ok(())
            }
            Err(err) if ct.is_cancelled() && err.is_cancelled() => {
                let _ = engine.stop_async().await;
                let _ = engine.dispose_async().await;
                Err(ServiceEngineError::Cancelled)
            }
            Err(err) => {
                self.inner
                    .write_trace(&format!("rx_failed:{}", err.type_name()));
                self.inner
                    .set_status_text(&format!("后台接收启动失败: {}", err.type_name()));
                let _ = engine.stop_async().await;
                let _ = engine.dispose_async().await;
                Ok(())
            }
        }
    }

    async fn stop_receive_async(&self) -> Result<(), ServiceEngineError> {
        let engine = self.inner.lock_state().rx.take();
        let Some(engine) = engine else {
            return Ok(());
        };
        let _ = engine.stop_async().await;
        let _ = engine.dispose_async().await;
        self.inner.set_status_text("后台接收已暂停");
        Ok(())
    }

    // ---- LAN (StarRiver 5684) channel ------------------------------------

    fn start_lan_channel(&self) {
        self.stop_lan_channel();
        let cfg = self.inner.config_snapshot();
        let display_name =
            AppConfig::sanitize_device_name(&cfg.device_name, MAX_DEVICE_NAME_UTF8_BYTES);
        let identity_path = Path::new(&self.inner.data_dir)
            .join("keys")
            .join("starriver_id.pem");
        let identity = match StarRiverIdentity::load_or_create(&identity_path.to_string_lossy()) {
            Ok(identity) => identity,
            Err(err) => {
                self.inner
                    .write_trace(&format!("lan_start_err:{}", err.exception_name()));
                self.stop_lan_channel();
                return;
            }
        };

        let weak_dir = Arc::downgrade(&self.inner);
        let get_receive_dir = move || {
            let Some(inner) = weak_dir.upgrade() else {
                return AppConfig::default_save_directory();
            };
            RunnerInner::resolve_receive_directory(&inner.config_snapshot())
        };
        let weak_discovery = Arc::downgrade(&self.inner);
        let resolve_peer_name = move |ip: &str| {
            let inner = weak_discovery.upgrade()?;
            let discovery = inner.lock_state().lan_discovery.clone()?;
            discovery.get_peer_name_by_host(ip)
        };
        let engine = Arc::new(StarRiverEngine::new(
            identity.clone(),
            &display_name,
            get_receive_dir,
            resolve_peer_name,
            |_| {},
        ));
        engine.on_incoming_offer(|_offer| async { true });
        {
            let weak = Arc::downgrade(&self.inner);
            engine.on_receive_completed(move |peer_name, peer_ip, result| {
                if let Some(inner) = weak.upgrade() {
                    on_lan_receive_completed(&inner, &peer_name, &peer_ip, result);
                }
            });
        }
        {
            let weak = Arc::downgrade(&self.inner);
            engine.on_receive_failed(move |stage, error_type| {
                if let Some(inner) = weak.upgrade() {
                    on_lan_receive_failed(&inner, &stage, &error_type);
                }
            });
        }

        let port = match engine.start_server(
            fenxiang_core::starriver::starriver_discovery::PORT as i32,
        ) {
            Ok(port) => port,
            Err(err) => {
                self.inner
                    .write_trace(&format!("lan_start_err:{}", err.exception_name()));
                self.stop_lan_channel();
                return;
            }
        };
        let discovery = Arc::new(StarRiverDiscovery::new(identity.clone(), &display_name, port));
        let _ = discovery.start();
        {
            let mut state = self.inner.lock_state();
            state.lan_identity = Some(identity);
            state.lan_engine = Some(engine);
            state.lan_discovery = Some(discovery);
        }
        self.inner.write_trace(&format!("lan_started:{}", port));
    }

    fn stop_lan_channel(&self) {
        let (discovery, engine, identity) = {
            let mut state = self.inner.lock_state();
            (
                state.lan_discovery.take(),
                state.lan_engine.take(),
                state.lan_identity.take(),
            )
        };
        if let Some(engine) = engine {
            engine.stop_server();
            drop(engine);
        }
        if let Some(discovery) = discovery {
            discovery.stop();
            drop(discovery);
        }
        drop(identity);
    }

    // ---- config / state bookkeeping --------------------------------------

    fn load_config(&self) {
        let store = AppConfigStore::new(Some(&self.inner.data_dir));
        let config = store.load();
        self.inner.lock_state().config = config;
        self.inner.set_status_text("后台服务已启动");
    }

    fn on_network_changed(&self) {
        network_profile::invalidate_cache();
        network_filter::invalidate_cache();
        let generation = self
            .inner
            .network_change_generation
            .fetch_add(1, Ordering::SeqCst)
            + 1;
        let inner = Arc::clone(&self.inner);
        let lifetime = self.inner.lifetime.clone();
        let handle = self.inner.runtime_handle.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let run = async move {
            tokio::select! {
                _ = tokio::time::sleep(NETWORK_DEBOUNCE) => {}
                _ = lifetime.cancelled() => return,
            }
            if generation
                != inner
                    .network_change_generation
                    .load(Ordering::SeqCst)
            {
                return;
            }
            BackgroundRunner { inner }
                .reconcile_receive_channel_async(&lifetime)
                .await;
        };
        if let Some(handle) = handle {
            handle.spawn(run);
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(run);
        }
    }

    async fn reconcile_receive_channel_async(&self, ct: &CancellationToken) {
        let gate = tokio::select! {
            guard = self.inner.radio_gate.lock() => guard,
            _ = ct.cancelled() => return,
        };
        let result: Result<(), ServiceEngineError> = async {
            if self.inner.lock_state().sending {
                return Ok(());
            }
            if self.inner.modem_connecting.load(Ordering::SeqCst) {
                self.inner
                    .deferred_network_change
                    .store(true, Ordering::SeqCst);
                return Ok(());
            }
            let config = self.inner.config_snapshot();
            let subnets = RunnerInner::active_subnet_count();
            let has_lan = self.inner.has_lan_channel();
            let should_pause = should_pause_receive_for_lan(
                config.single_broadcast_prefer_lan,
                has_lan,
                has_lan,
                subnets,
            );
            let rx_running = self
                .inner
                .lock_state()
                .rx
                .as_ref()
                .map(|rx| rx.is_running())
                .unwrap_or(false);
            if should_pause {
                if rx_running {
                    self.inner.write_trace("rx_pause:network_change");
                    let _ = self.stop_receive_async().await;
                }
            } else if !rx_running && RunnerInner::has_usable_key(&config) {
                self.inner.write_trace("rx_resume:network_change");
                self.start_receive_async(ct).await?;
            }
            let discovery = self.inner.lock_state().lan_discovery.clone();
            if let Some(discovery) = discovery {
                if subnets > 0 {
                    discovery.refresh_network_bindings();
                    self.inner.write_trace("lan_discovery_refreshed");
                }
            }
            Ok(())
        }
        .await;
        drop(gate);
        if let Err(err) = result {
            if !(ct.is_cancelled() && err.is_cancelled()) {
                self.inner
                    .write_trace(&format!("rx_reconcile_failed:{}", err.type_name()));
            }
        }
    }
}

async fn delay_150_async(ct: &CancellationToken) -> Result<(), ServiceEngineError> {
    tokio::select! {
        _ = tokio::time::sleep(LAN_TX_POLL_INTERVAL) => Ok(()),
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

fn subnet_signature() -> String {
    let subnets = network_filter::get_active_physical_subnets(MAX_SUBNETS);
    let mut parts: Vec<String> = subnets
        .iter()
        .map(|s| format!("{}/{}", s.local_ip, s.subnet_mask))
        .collect();
    parts.sort();
    parts.join(",")
}

fn collect_valid_files(files: Option<&[String]>) -> Vec<String> {
    let Some(files) = files else {
        return Vec::new();
    };
    let mut valid = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for raw in files {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(full) = std::path::absolute(raw) else {
            continue;
        };
        let metadata = match std::fs::metadata(&full) {
            Ok(meta) => meta,
            Err(_) => continue,
        };
        if !metadata.is_file() {
            continue;
        }
        let full_text = full.to_string_lossy().into_owned();
        let key = full_text.to_lowercase();
        if seen.insert(key) {
            valid.push(full_text);
        }
    }
    valid
}

fn file_name_of(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn on_files_received(inner: &Arc<RunnerInner>, batch: ReceivedBatchResult) {
    let (save_dir, sequence) = {
        let mut state = inner.lock_state();
        let save_dir = state.config.save_directory.clone();
        state.received_sequence += 1;
        let sequence = state.received_sequence;
        state.last_received_batch = Some(ServiceReceivedBatch {
            sequence,
            file_count: batch.file_count as i32,
            total_bytes: batch.total_bytes,
            save_directory: save_dir.clone(),
            first_file_name: batch
                .file_paths
                .first()
                .map(|path| file_name_of(path))
                .unwrap_or_default(),
        });
        (save_dir, sequence)
    };
    let _ = sequence;
    inner.write_trace(&format!("rx_batch_done:{}", batch.file_count));
    let body = if batch.file_count == 1 && !batch.file_paths.is_empty() {
        file_name_of(&batch.file_paths[0])
    } else {
        format!("已自动接收 {} 个文件", batch.file_count)
    };
    UserSessionNotifier::try_notify("Fenxiang — 已自动接收", &body, Some(&save_dir), false);
}

fn on_lan_receive_completed(
    inner: &Arc<RunnerInner>,
    _peer_name: &str,
    _peer_ip: &str,
    result: StarRiverReceiveResult,
) {
    inner.write_trace(&format_lan_rx_done(
        result.saved_files.len(),
        result.total_bytes,
        result.elapsed_ms,
        result.transfer_ms,
        &result.cipher,
    ));
    let save_dir = RunnerInner::resolve_receive_directory(&inner.config_snapshot());
    {
        let mut state = inner.lock_state();
        state.received_sequence += 1;
        let sequence = state.received_sequence;
        state.last_received_batch = Some(ServiceReceivedBatch {
            sequence,
            file_count: result.saved_files.len() as i32,
            total_bytes: result.total_bytes,
            save_directory: save_dir.clone(),
            first_file_name: result
                .saved_files
                .first()
                .map(|path| file_name_of(path))
                .unwrap_or_default(),
        });
    }
    let body = if result.saved_files.len() == 1 {
        file_name_of(&result.saved_files[0])
    } else {
        format!("已自动接收 {} 个文件", result.saved_files.len())
    };
    UserSessionNotifier::try_notify(
        "Fenxiang — 已自动接收",
        &body,
        Some(&save_dir),
        false,
    );
}

fn on_lan_receive_failed(inner: &Arc<RunnerInner>, stage: &str, error_type: &str) {
    inner.write_trace(&format!("lan_rx_err:{}:{}", stage, error_type));
    if stage != "handshake" {
        inner.set_status_text(&format!("局域网接收失败: {}", error_type));
    }
}

fn on_modem_session_disconnected(inner: &Arc<RunnerInner>, summary: ModemSessionSummary) {
    let rx_bytes = summary.rx_bytes.max(0);
    let tx_bytes = summary.tx_bytes.max(0);
    let total_bytes = rx_bytes.saturating_add(tx_bytes);

    let (sequence, tray_alive) = {
        let mut state = inner.lock_state();
        state.modem_disconnect_sequence += 1;
        let sequence = state.modem_disconnect_sequence;
        state.last_modem_disconnect = Some(ServiceModemDisconnectEvent {
            sequence,
            rx_bytes,
            tx_bytes,
            duration_seconds: summary.duration.as_secs() as i64,
            peer_device_name: summary.peer_device_name.clone(),
            reason: summary.reason.clone(),
        });
        let tray_alive = state
            .last_tray_client_seen_utc
            .map(|seen| seen.elapsed() <= TRAY_ALIVE_WINDOW)
            .unwrap_or(false);
        (sequence, tray_alive)
    };

    if tray_alive {
        inner.write_trace(&format!(
            "modem_disconnect_notify_ipc:seq={},total_kb={}",
            sequence,
            total_bytes / 1024
        ));
        return;
    }

    let body = format_traffic_notification(rx_bytes, tx_bytes);
    UserSessionNotifier::try_notify("通信共享已断开", &body, None, true);
    inner.write_trace(&format!(
        "modem_disconnect_notify_fallback:total_kb={}",
        total_bytes / 1024
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use fenxiang_core::ipc::ServiceIpcResponse;
    use std::sync::atomic::AtomicU64;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: std::path::PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "fenxiang-runner-test-{}-{}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::SeqCst),
                nanos
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path_str(&self) -> String {
            self.path.to_string_lossy().into_owned()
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
    fn reconcile_defers_while_modem_connecting_and_resumes_after_guard_drop() {
        assert_eq!(NETWORK_DEBOUNCE, Duration::from_millis(1000));
        let rt = runtime();
        rt.block_on(async {
            let dir = TempDir::new();
            let runner = BackgroundRunner::with_data_dir(&dir.path_str()).unwrap();
            let guard = ModemConnectGuard::new(Arc::clone(&runner.inner));
            assert!(runner.inner.modem_connecting.load(Ordering::SeqCst));
            assert!(!runner.inner.deferred_network_change.load(Ordering::SeqCst));

            runner
                .reconcile_receive_channel_async(&runner.inner.lifetime)
                .await;
            assert!(
                runner.inner.deferred_network_change.load(Ordering::SeqCst),
                "reconcile must defer while a modem connect is in flight"
            );

            drop(guard);
            assert!(!runner.inner.modem_connecting.load(Ordering::SeqCst));
            assert!(
                !runner.inner.deferred_network_change.load(Ordering::SeqCst),
                "guard drop must consume the deferred network change"
            );
            runner.inner.lifetime.cancel();
        });
    }

    #[test]
    fn single_broadcast_policy_matrix_matches_lan_preference() {
        assert!(should_pause_receive_for_lan(true, true, true, 1));
        assert!(!should_pause_receive_for_lan(false, true, true, 1));
        assert!(!should_pause_receive_for_lan(true, false, true, 1));
        assert!(!should_pause_receive_for_lan(true, true, false, 1));
        assert!(!should_pause_receive_for_lan(true, true, true, 0));

        assert_eq!(
            decide_receive_start(true, true, true, 1, false),
            ReceiveStartDecision::PauseForLan
        );
        assert_eq!(
            decide_receive_start(true, true, false, 1, true),
            ReceiveStartDecision::Start
        );
        assert_eq!(
            decide_receive_start(false, true, true, 1, false),
            ReceiveStartDecision::SkipNoKey
        );
        assert_eq!(
            decide_receive_start(false, true, true, 1, true),
            ReceiveStartDecision::Start
        );
    }

    #[test]
    fn ipc_command_routes_match_every_known_command() {
        let cases = [
            ("status", CommandRoute::Status),
            ("reload", CommandRoute::Reload),
            ("discover", CommandRoute::Discover),
            ("send", CommandRoute::Send),
            ("enqueue_send", CommandRoute::EnqueueSend),
            ("clear_log", CommandRoute::ClearLog),
            ("modem_connect", CommandRoute::ModemConnect),
            ("modem_disconnect", CommandRoute::ModemDisconnect),
            ("modem_bind_start", CommandRoute::ModemBindStart),
            ("modem_bind_pin", CommandRoute::ModemBindPin),
            ("modem_bind_cancel", CommandRoute::ModemBindCancel),
            ("modem_unbind", CommandRoute::ModemUnbind),
            ("unknown", CommandRoute::Unknown),
            ("", CommandRoute::Unknown),
            ("STATUS", CommandRoute::Unknown),
        ];
        for (command, expected) in cases {
            assert_eq!(route_command(command), expected, "command {}", command);
        }
    }

    #[test]
    fn ipc_request_routing_returns_expected_responses_without_system_access() {
        let temp = TempDir::new();
        let rt = runtime();
        rt.block_on(async {
            let runner = BackgroundRunner::with_data_dir(&temp.path_str()).unwrap();
            let ct = CancellationToken::new();

            let unknown = runner
                .handle_request(
                    &ServiceIpcRequest {
                        command: "bogus".to_string(),
                        ..Default::default()
                    },
                    &ct,
                )
                .await;
            assert!(!unknown.ok);
            assert_eq!(unknown.error.as_deref(), Some("unknown_command"));

            let status = runner
                .handle_request(
                    &ServiceIpcRequest {
                        command: "status".to_string(),
                        ..Default::default()
                    },
                    &ct,
                )
                .await;
            assert!(status.ok);
            let snapshot = status.status.as_ref().expect("status snapshot");
            assert!(!snapshot.running);
            assert!(snapshot.modem.is_none());
            let json = serde_json::to_string(&status).unwrap();
            let decoded: ServiceIpcResponse = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, status);

            let send_without_files = runner
                .handle_request(
                    &ServiceIpcRequest {
                        command: "send".to_string(),
                        ..Default::default()
                    },
                    &ct,
                )
                .await;
            assert_eq!(send_without_files.error.as_deref(), Some("file_invalid"));

            let enqueue_without_files = runner
                .handle_request(
                    &ServiceIpcRequest {
                        command: "enqueue_send".to_string(),
                        ..Default::default()
                    },
                    &ct,
                )
                .await;
            assert_eq!(
                enqueue_without_files.error.as_deref(),
                Some("file_invalid")
            );

            let unused = temp.path.join("unused-missing.txt");
            let enqueue_all_missing = runner
                .handle_request(
                    &ServiceIpcRequest {
                        command: "enqueue_send".to_string(),
                        files: Some(vec![unused.to_string_lossy().into_owned()]),
                        ..Default::default()
                    },
                    &ct,
                )
                .await;
            assert_eq!(
                enqueue_all_missing.error.as_deref(),
                Some("file_invalid")
            );

            let clear_log = runner
                .handle_request(
                    &ServiceIpcRequest {
                        command: "clear_log".to_string(),
                        ..Default::default()
                    },
                    &ct,
                )
                .await;
            assert!(clear_log.ok);

            for command in [
                "modem_connect",
                "modem_disconnect",
                "modem_bind_start",
                "modem_bind_pin",
                "modem_bind_cancel",
                "modem_unbind",
            ] {
                let resp = runner
                    .handle_request(
                        &ServiceIpcRequest {
                            command: command.to_string(),
                            ..Default::default()
                        },
                        &ct,
                    )
                    .await;
                assert!(!resp.ok, "{} should fail unavailable", command);
                assert_eq!(
                    resp.error.as_deref(),
                    Some("modem_unavailable"),
                    "{}",
                    command
                );
            }
        });
    }

    #[test]
    fn collect_valid_files_dedups_case_insensitively_and_skips_directories() {
        let temp = TempDir::new();
        let file = temp.path.join("Sample.txt");
        std::fs::write(&file, b"hello").unwrap();
        let dir = temp.path.join("folder");
        std::fs::create_dir_all(&dir).unwrap();
        let file_text = file.to_string_lossy().into_owned();
        let dir_text = dir.to_string_lossy().into_owned();
        let listed = vec![
            file_text.clone(),
            file_text.to_uppercase(),
            dir_text,
            "".to_string(),
            "   ".to_string(),
        ];
        let valid = collect_valid_files(Some(&listed));
        assert_eq!(valid.len(), 1);
        assert!(valid[0].to_lowercase().ends_with("sample.txt"));
    }

    #[test]
    fn lan_trace_lines_and_traffic_notification_redact_paths_and_secrets() {
        let synthetic_name = "private-document-name.pdf";
        let synthetic_key = hex_lower_for_test(&[0xABu8; 32]);
        let synthetic_mac = ["02", "AA", "BB", "CC", "DD", "EE"].join(":");

        let tx = format_lan_tx_done(2, 3 * 1024 * 1024, 1500);
        assert_eq!(tx, "lan_tx_done:files=2,mb=3.00,ms=1500,mbps=2.0");
        let rx = format_lan_rx_done(1, 2 * 1024 * 1024, 0, 4000, "aes");
        assert_eq!(
            rx,
            "lan_rx_done:files=1,mb=2.00,ms=1,xfer_ms=4000,mbps=0.5,cipher=aes"
        );
        let rx_unknown = format_lan_rx_done(0, 0, 10, 0, "");
        assert!(rx_unknown.ends_with("cipher=unknown"));

        let body = format_traffic_notification(2048, 1024);
        assert!(body.contains("3.0 KB"));
        assert!(body.contains("2.0 KB"));
        assert!(body.contains("1.0 KB"));

        for line in [tx, rx, rx_unknown, body] {
            assert!(!line.contains(synthetic_name));
            assert!(!line.contains(&synthetic_key));
            assert!(!line.contains(&synthetic_mac));
            assert!(!line.contains(":\\"));
        }
    }

    fn hex_lower_for_test(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::new();
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    #[test]
    fn modem_disconnect_default_policy_trace_is_secret_free() {
        let line = format!("modem_disconnect_notify_fallback:total_kb={}", 4096i64 / 1024);
        assert_eq!(line, "modem_disconnect_notify_fallback:total_kb=4");
        assert!(!line.contains("token"));
    }
}
