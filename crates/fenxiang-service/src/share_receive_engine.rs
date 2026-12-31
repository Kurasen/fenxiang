//! Port of `Fenxiang.App/Services/ShareReceiveEngine.cs`.
//!
//! Background phone -> PC auto-receiver: passive BLE advertisement, FE35 GATT
//! service, on-demand Wi-Fi Direct GO, TCP control/business channels and the
//! fixed-port DFile UDP batch receiver.

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fenxiang_core::auth::{AuthKeyBundle, AuthKeyLoader};
use fenxiang_core::config::{AppConfig, MAX_DEVICE_NAME_UTF8_BYTES};
use fenxiang_core::identity::LocalIdentityStore;
use fenxiang_core::protocol::ble_adv::{self, BleAdvertisementConfig};
use fenxiang_core::protocol::ccmp::{
    decode_control_frame, encode_control_frame, CcmpControlFrame, CcmpFrame, ControlFrameDecoder,
};
use fenxiang_core::protocol::control_crypto;
use fenxiang_core::protocol::dfile::{DfileReceivedFile, DfileReceiveResult, DfileUdpReceiver};
use fenxiang_core::protocol::dtcp::{
    self, DtcpCommandReceiver, DtcpDataReceiver, DtcpPreview,
};
use fenxiang_core::protocol::handshake::ReceiveHandshake;
use fenxiang_core::protocol::p2p_codec;
use fenxiang_core::protocol::socket_exchange::SocketRequestResponder;
use fenxiang_core::protocol::ProtocolError;
use fenxiang_radio::adaptive_ble::AdaptiveBleAdvertiser;
use fenxiang_radio::ble_gatt_server::BleGattShareServer;
use fenxiang_radio::bluetooth_adapter;
use fenxiang_radio::wifi_direct::{WifiDirectGoCredentials, WifiDirectGoHost};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;

use crate::{startup_log_write, CancellationToken, SendFuture, SendWrapper, ServiceEngineError};

const GO_START_TIMEOUT: Duration = Duration::from_secs(25);
const CHANNEL_ACCEPT_TIMEOUT: Duration = Duration::from_secs(60);
const PREVIEW_WAIT_TIMEOUT: Duration = Duration::from_secs(60);
const GO_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const POST_TRANSFER_GO_GRACE: Duration = Duration::from_secs(4);
const ADVERTISING_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(45);
const DTCP_READ_TIMEOUT_MS: i32 = 60_000;
const DFILE_READ_TIMEOUT_MS: i32 = 60_000;
const UDP_PORT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const GO_IDLE_TIMEOUT_MS: i64 = 45_000;
const POST_TRANSFER_GO_GRACE_MS: i64 = 4_000;

/// One automatically delivered inbound batch. Contains only local final paths,
/// byte counts and the DFile transaction id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedBatchResult {
    pub trans_id: u16,
    pub file_paths: Vec<String>,
    pub total_bytes: i64,
    pub file_count: usize,
}

/// Builds the public result for one completed DFile batch.
pub fn received_batch_from_result(result: &DfileReceiveResult) -> ReceivedBatchResult {
    let paths: Vec<String> = result
        .files
        .iter()
        .map(|file: &DfileReceivedFile| file.final_path.clone())
        .collect();
    let total_bytes: i64 = result.files.iter().map(|file| file.size).sum();
    ReceivedBatchResult {
        trans_id: result.trans_id,
        file_count: paths.len(),
        file_paths: paths,
        total_bytes,
    }
}

/// Single-assignment result slot with cancellation semantics matching the
/// C# `TaskCompletionSource` fields on `ActiveBatch`.
struct BatchSlot<T: Clone> {
    tx: watch::Sender<Option<Result<T, ()>>>,
}

impl<T: Clone> BatchSlot<T> {
    fn new() -> Self {
        let (tx, _rx) = watch::channel(None);
        Self { tx }
    }

    fn try_set(&self, value: T) {
        let is_set = self.tx.borrow().is_some();
        if !is_set {
            self.tx.send_replace(Some(Ok(value)));
        }
    }

    fn cancel(&self) {
        let is_set = self.tx.borrow().is_some();
        if !is_set {
            self.tx.send_replace(Some(Err(())));
        }
    }

    async fn wait(&self, ct: &CancellationToken) -> Result<T, ServiceEngineError> {
        let mut rx = self.tx.subscribe();
        loop {
            let current = {
                let borrow = rx.borrow_and_update();
                borrow.clone()
            };
            if let Some(result) = current {
                return result.map_err(|_| ServiceEngineError::Cancelled);
            }
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() {
                        return Err(ServiceEngineError::Cancelled);
                    }
                }
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            }
        }
    }

    async fn wait_with_timeout(
        &self,
        timeout: Duration,
        ct: &CancellationToken,
    ) -> Result<T, ServiceEngineError> {
        match tokio::time::timeout(timeout, self.wait(ct)).await {
            Ok(result) => result,
            Err(_) => Err(ServiceEngineError::Timeout(
                "Timed out while waiting for the inbound batch stage".to_string(),
            )),
        }
    }
}

struct ActiveBatch {
    session: BatchSlot<Vec<u8>>,
    preview: BatchSlot<DtcpPreview>,
    dfile: BatchSlot<DfileReceiveResult>,
    udp_port: BatchSlot<i32>,
}

impl ActiveBatch {
    fn new() -> Self {
        Self {
            session: BatchSlot::new(),
            preview: BatchSlot::new(),
            dfile: BatchSlot::new(),
            udp_port: BatchSlot::new(),
        }
    }

    fn cancel(&self) {
        self.session.cancel();
        self.preview.cancel();
        self.dfile.cancel();
        self.udp_port.cancel();
    }
}

struct ReceiveState {
    running: bool,
    disposed: bool,
    status_text: String,
    identity: Option<LocalIdentityStore>,
    auth3: Option<AuthKeyBundle>,
    summary6: Option<Vec<u8>>,
    ble_handshake: Option<ReceiveHandshake>,
    last_adv_config: Option<BleAdvertisementConfig>,
    active_config: Option<AppConfig>,
    lifetime: Option<CancellationToken>,
    keepalive_task: Option<JoinHandle<()>>,
    gatt_server: Option<SendWrapper<BleGattShareServer>>,
    advertiser: Option<SendWrapper<AdaptiveBleAdvertiser>>,
    go_host: Option<SendWrapper<WifiDirectGoHost>>,
    go_credentials: Option<WifiDirectGoCredentials>,
    control_listener: Option<Arc<TcpListener>>,
    go_session_token: Option<CancellationToken>,
    go_start_rx: Option<watch::Receiver<Option<bool>>>,
    go_start_handle: Option<JoinHandle<()>>,
    go_generation: i64,
    active_control_connections: i64,
    last_go_activity_ms: i64,
    accept_task: Option<JoinHandle<()>>,
    watchdog_task: Option<JoinHandle<()>>,
    channel_listeners: Vec<Arc<TcpListener>>,
    channel_tasks: Vec<JoinHandle<()>>,
    active_batch: Option<Arc<ActiveBatch>>,
    on_files_received: Option<Arc<dyn Fn(ReceivedBatchResult) + Send + Sync>>,
    on_status_changed: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

impl ReceiveState {
    fn new() -> Self {
        Self {
            running: false,
            disposed: false,
            status_text: "已停止".to_string(),
            identity: None,
            auth3: None,
            summary6: None,
            ble_handshake: None,
            last_adv_config: None,
            active_config: None,
            lifetime: None,
            keepalive_task: None,
            gatt_server: None,
            advertiser: None,
            go_host: None,
            go_credentials: None,
            control_listener: None,
            go_session_token: None,
            go_start_rx: None,
            go_start_handle: None,
            go_generation: 0,
            active_control_connections: 0,
            last_go_activity_ms: 0,
            accept_task: None,
            watchdog_task: None,
            channel_listeners: Vec::new(),
            channel_tasks: Vec::new(),
            active_batch: None,
            on_files_received: None,
            on_status_changed: None,
        }
    }
}

struct TcpControlChannel {
    stream: TcpStream,
    decoder: ControlFrameDecoder,
    pending: VecDeque<Vec<u8>>,
}

impl TcpControlChannel {
    fn new(stream: TcpStream) -> Result<Self, ServiceEngineError> {
        let decoder = ControlFrameDecoder::new(65536, 128)?;
        Ok(Self {
            stream,
            decoder,
            pending: VecDeque::new(),
        })
    }

    async fn read_async(&mut self, ct: &CancellationToken) -> Result<Vec<u8>, ServiceEngineError> {
        if let Some(packet) = self.pending.pop_front() {
            return Ok(packet);
        }
        let mut buffer = [0u8; 4096];
        loop {
            let read = tokio::select! {
                result = self.stream.read(&mut buffer) => result?,
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            };
            if read == 0 {
                return Err(ServiceEngineError::Io(
                    "The TCP control channel closed before a complete frame".to_string(),
                ));
            }
            let frames = self.decoder.feed(&buffer[..read])?;
            for frame in frames {
                self.pending.push_back(encode_control_frame(&frame)?);
            }
            if let Some(packet) = self.pending.pop_front() {
                return Ok(packet);
            }
        }
    }

    async fn write_async(
        &mut self,
        payload: &[u8],
        ct: &CancellationToken,
    ) -> Result<(), ServiceEngineError> {
        tokio::select! {
            result = async {
                self.stream.write_all(payload).await?;
                self.stream.flush().await?;
                Ok::<(), std::io::Error>(())
            } => result.map_err(ServiceEngineError::from),
            _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
        }
    }
}

struct ReceiveCore {
    data_directory: Option<String>,
    lifecycle: Semaphore,
    ble_gate: Semaphore,
    go_gate: Semaphore,
    state: Mutex<ReceiveState>,
}

impl ReceiveCore {
    fn new(data_directory: Option<&str>) -> Self {
        Self {
            data_directory: data_directory
                .filter(|value| !value.trim().is_empty())
                .map(|value| value.to_string()),
            lifecycle: Semaphore::new(1),
            ble_gate: Semaphore::new(1),
            go_gate: Semaphore::new(1),
            state: Mutex::new(ReceiveState::new()),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, ReceiveState> {
        self.state.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn raise_status(&self, text: &str) {
        let handler = {
            let mut state = self.lock_state();
            state.status_text = text.to_string();
            state.on_status_changed.clone()
        };
        if let Some(handler) = handler {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handler(text.to_string())
            }));
        }
    }

    fn touch_go_activity(&self) {
        let mut state = self.lock_state();
        state.last_go_activity_ms = now_ms();
    }

    fn new_handshake_from_state(
        state: &ReceiveState,
    ) -> Result<ReceiveHandshake, ServiceEngineError> {
        let identity = state.identity.as_ref().ok_or_else(|| {
            ServiceEngineError::InvalidOperation("The receive service is not started.".to_string())
        })?;
        let auth3 = state.auth3.as_ref().ok_or_else(|| {
            ServiceEngineError::InvalidOperation("Auth3 is not loaded.".to_string())
        })?;
        let summary6 = state.summary6.as_ref().ok_or_else(|| {
            ServiceEngineError::InvalidOperation("Local summary is not loaded.".to_string())
        })?;
        let private_pkcs8 = identity.private_pkcs8();
        let public_spki = identity.public_spki();
        Ok(ReceiveHandshake::new(
            &private_pkcs8,
            &public_spki,
            auth3.clone(),
            summary6,
            true,
            None,
        )?)
    }

    fn cleanup_ble_resources(&self) {
        let (mut gatt, mut advertiser) = {
            let mut state = self.lock_state();
            (state.gatt_server.take(), state.advertiser.take())
        };
        if let Some(gatt) = gatt.as_mut() {
            gatt.stop();
            gatt.dispose();
        }
        if let Some(advertiser) = advertiser.as_mut() {
            advertiser.stop();
            advertiser.dispose();
        }
    }

    fn cleanup_identity_resources(&self) {
        let mut state = self.lock_state();
        state.identity = None;
        state.auth3 = None;
        state.summary6 = None;
        state.ble_handshake = None;
        state.last_adv_config = None;
    }

    fn cleanup_failed_start(&self) {
        let lifetime = {
            let mut state = self.lock_state();
            state.lifetime.take()
        };
        if let Some(lifetime) = lifetime {
            lifetime.cancel();
        }
        self.cleanup_ble_resources();
        self.cleanup_identity_resources();
        let mut state = self.lock_state();
        state.active_config = None;
        state.lifetime = None;
    }

    async fn start_async(
        self: &Arc<Self>,
        config: &AppConfig,
        ct: &CancellationToken,
    ) -> Result<(), ServiceEngineError> {
        let _permit = tokio::select! {
            permit = self.lifecycle.acquire() => permit.map_err(|_| ServiceEngineError::Internal("lifecycle semaphore closed".to_string()))?,
            _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
        };

        {
            let state = self.lock_state();
            if state.disposed {
                return Err(ServiceEngineError::ObjectDisposed(
                    "ShareReceiveEngine".to_string(),
                ));
            }
            if state.running {
                return Err(ServiceEngineError::InvalidOperation(
                    "The receive service is already running.".to_string(),
                ));
            }
        }

        let key_path = config
            .auth3_key_path
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                ServiceEngineError::InvalidOperation(
                    "No external Auth3 key file path is configured".to_string(),
                )
            })?;

        self.raise_status("正在加载本机身份与密钥");
        let identity = LocalIdentityStore::load_or_create(self.data_directory.as_deref())?;
        let auth3 = AuthKeyLoader::load_key_bundle(key_path)?;
        let mac6 = tokio::select! {
            result = bluetooth_adapter::get_local_bluetooth_mac6() => result?,
            _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
        };
        let summary6 = AuthKeyLoader::transform_summary(&mac6, &auth3)?;

        let device_name =
            AppConfig::sanitize_device_name(&config.device_name, MAX_DEVICE_NAME_UTF8_BYTES);
        let adv_config = ble_adv::build_config(
            &summary6,
            &device_name,
            &identity.public_spki(),
            false,
        )?;

        let lifetime = CancellationToken::new();
        {
            let mut state = self.lock_state();
            state.identity = Some(identity);
            state.auth3 = Some(auth3);
            state.summary6 = Some(summary6);
            state.last_adv_config = Some(adv_config.clone());
            state.lifetime = Some(lifetime.clone());
            state.active_config = Some(config.clone());
        }

        self.raise_status("正在启动 FE35 GATT 接收服务");
        let mut gatt = SendWrapper::new(BleGattShareServer::new());
        let handler_core = self.clone();
        let handler_token = lifetime.clone();
        gatt.set_on_write_received(move |packet| {
            let core = handler_core.clone();
            let token = handler_token.clone();
            async move { core.on_gatt_write_async(packet, &token).await }
        });
        if let Err(err) = SendFuture(Box::pin(gatt.start_async())).await {
            gatt.stop();
            gatt.dispose();
            self.cleanup_failed_start();
            return Err(ServiceEngineError::from(err));
        }
        {
            let mut state = self.lock_state();
            state.gatt_server = Some(gatt);
        }

        self.raise_status("正在发射 0e50 被动接收广播");
        let mut advertiser = SendWrapper::new(AdaptiveBleAdvertiser::new());
        if let Err(err) = advertiser.start(&adv_config) {
            let mut advertiser = advertiser;
            advertiser.stop();
            advertiser.dispose();
            self.cleanup_failed_start();
            return Err(ServiceEngineError::from(err));
        }
        startup_log_write(&format!("rx_adv_backend:{}", advertiser.backend_name()));
        if let Some(reason) = advertiser.last_fallback_reason() {
            startup_log_write(&format!("rx_adv_fallback:{}", reason));
        }
        {
            let mut state = self.lock_state();
            state.advertiser = Some(advertiser);
            state.running = true;
        }

        let keepalive_core = self.clone();
        let keepalive_token = lifetime.clone();
        let keepalive = tokio::spawn(async move {
            keepalive_core
                .advertising_keepalive_loop(keepalive_token)
                .await;
        });
        {
            let mut state = self.lock_state();
            state.keepalive_task = Some(keepalive);
        }

        self.raise_status("正在接收（自动接收全部入站分享）");
        startup_log_write("rx_started");
        Ok(())
    }

    async fn stop_async(self: &Arc<Self>) -> Result<(), ServiceEngineError> {
        if self.lock_state().disposed {
            return Ok(());
        }
        let _permit = self
            .lifecycle
            .acquire()
            .await
            .map_err(|_| ServiceEngineError::Internal("lifecycle semaphore closed".to_string()))?;

        let (keepalive, lifetime, batch) = {
            let mut state = self.lock_state();
            state.running = false;
            state.active_config = None;
            let keepalive = state.keepalive_task.take();
            let lifetime = state.lifetime.take();
            let batch = state.active_batch.take();
            (keepalive, lifetime, batch)
        };

        if let Some(lifetime) = &lifetime {
            lifetime.cancel();
        }
        if let Some(batch) = &batch {
            batch.cancel();
        }

        self.cleanup_ble_resources();

        // Force-close any on-demand GO session.
        self.stop_go_session_async(-1, "service_stop").await;

        if let Some(mut keepalive) = keepalive {
            let _ = tokio::time::timeout(Duration::from_secs(5), &mut keepalive).await;
            keepalive.abort();
        }

        self.cleanup_identity_resources();
        self.raise_status("已停止");
        Ok(())
    }

    async fn dispose_async(self: &Arc<Self>) -> Result<(), ServiceEngineError> {
        if self.lock_state().disposed {
            return Ok(());
        }
        self.stop_async().await?;
        let mut state = self.lock_state();
        state.disposed = true;
        Ok(())
    }

    // ---- inbound GATT (BLE) ---------------------------------------------

    async fn on_gatt_write_async(
        self: &Arc<Self>,
        packet: Vec<u8>,
        ct: &CancellationToken,
    ) -> Option<Vec<u8>> {
        if packet.is_empty() {
            return None;
        }
        startup_log_write("rx_gatt_write");

        let ble_permit = tokio::select! {
            permit = self.ble_gate.acquire() => match permit {
                Ok(permit) => permit,
                Err(_) => return None,
            },
            _ = ct.cancelled() => return None,
        };

        let mut reply = None;
        let mut p2p_query = false;
        let mut p2p_context32: Option<Vec<u8>> = None;

        let handshake_result: Result<(), ServiceEngineError> = (|| {
            let frame = match decode_control_frame(&packet) {
                Ok(frame) => frame,
                Err(ProtocolError::Ccmp(_)) | Err(ProtocolError::Incomplete(_)) => {
                    return Ok(())
                }
                Err(error) => return Err(ServiceEngineError::from(error)),
            };

            if is_initial_query(&frame) {
                let mut state = self.lock_state();
                let fresh = Self::new_handshake_from_state(&state)?;
                state.ble_handshake = Some(fresh);
                drop(state);
                self.touch_go_activity();
                self.begin_preheat_go();
            }

            let mut handshake = {
                let mut state = self.lock_state();
                if state.ble_handshake.is_none() {
                    let fresh = Self::new_handshake_from_state(&state)?;
                    state.ble_handshake = Some(fresh);
                }
                state.ble_handshake.take().expect("handshake present")
            };

            if frame.header == 4 && (frame.metadata.kind == 2 || frame.metadata.kind == 0) {
                p2p_query = true;
                p2p_context32 = handshake.context32();
                if p2p_context32.is_none() {
                    self.lock_state().ble_handshake = Some(handshake);
                    return Ok(());
                }
                let _ = handshake.decode_payload(&packet)?;
            } else {
                let sender8 = random_bytes(8);
                match handshake.respond(&packet, &sender8) {
                    Ok(response) => {
                        reply = Some(response);
                        let phase = handshake.phase().to_string();
                        self.raise_status(&format!("BLE 握手阶段: {}", phase));
                        startup_log_write(&format!("rx_ble_phase:{}", phase));
                    }
                    Err(error) => {
                        self.lock_state().ble_handshake = Some(handshake);
                        return Err(ServiceEngineError::from(error));
                    }
                }
            }

            self.lock_state().ble_handshake = Some(handshake);
            Ok(())
        })();

        drop(ble_permit);

        if let Err(error) = handshake_result {
            startup_log_write(&format!("rx_err:{}", error.type_name()));
            return None;
        }

        if p2p_query {
            let go_ready = self.ensure_go_ready_async(Some(ct.clone())).await;
            if !go_ready {
                startup_log_write("rx_go_start_failed");
                return None;
            }
            let (credentials, listener) = {
                let state = self.lock_state();
                (state.go_credentials.clone(), state.control_listener.clone())
            };
            let (Some(credentials), Some(listener)) = (credentials, listener) else {
                startup_log_write("rx_go_start_failed");
                return None;
            };
            let Ok(local_addr) = listener.local_addr() else {
                startup_log_write("rx_go_start_failed");
                return None;
            };
            let port = local_addr.port() as i32;
            self.raise_status("已收到 P2P 查询，回发本机 GO 信息");
            startup_log_write("rx_go_offered");
            let context = p2p_context32.unwrap_or_default();
            match p2p_codec::encode_go_info_request(
                credentials.ssid().as_bytes(),
                credentials.passphrase().as_bytes(),
                credentials.mac6(),
                Some(credentials.ipv4()),
                credentials.channel() as i32,
                port,
                &context,
                &random_bytes(16),
            ) {
                Ok(encoded) => reply = Some(encoded),
                Err(error) => {
                    startup_log_write(&format!("rx_err:{}", error.type_name()));
                    return None;
                }
            }
        }

        reply
    }

    fn begin_preheat_go(self: &Arc<Self>) {
        let core = self.clone();
        tokio::spawn(async move {
            let _ = core.ensure_go_ready_async(None).await;
        });
    }

    async fn ensure_go_ready_async(
        self: &Arc<Self>,
        ct: Option<CancellationToken>,
    ) -> bool {
        {
            let state = self.lock_state();
            if state.go_credentials.is_some() && state.control_listener.is_some() {
                drop(state);
                self.touch_go_activity();
                return true;
            }
        }

        let (disposed, running, lifetime) = {
            let state = self.lock_state();
            (state.disposed, state.running, state.lifetime.clone())
        };
        if disposed || !running || lifetime.is_none() {
            return false;
        }

        loop {
            let existing_rx = {
                let state = self.lock_state();
                if state.go_credentials.is_some() && state.control_listener.is_some() {
                    drop(state);
                    self.touch_go_activity();
                    return true;
                }
                state.go_start_rx.clone()
            };
            if let Some(rx) = existing_rx {
                return match wait_go_start_result(rx, ct.as_ref(), lifetime.as_ref()).await {
                    Some(value) => value,
                    None => false,
                };
            }

            let permit = match &ct {
                Some(token) => {
                    tokio::select! {
                        permit = self.go_gate.acquire() => match permit {
                            Ok(permit) => permit,
                            Err(_) => return false,
                        },
                        _ = token.cancelled() => return false,
                    }
                }
                None => match self.go_gate.acquire().await {
                    Ok(permit) => permit,
                    Err(_) => return false,
                },
            };

            let wait_rx = {
                let mut state = self.lock_state();
                if state.go_credentials.is_some() && state.control_listener.is_some() {
                    drop(state);
                    self.touch_go_activity();
                    return true;
                }
                if let Some(rx) = state.go_start_rx.clone() {
                    Some(rx)
                } else {
                    let Some(config) = state.active_config.clone() else {
                        return false;
                    };
                    let Some(lifetime_token) = state.lifetime.clone() else {
                        return false;
                    };
                    state.go_generation += 1;
                    let session_gen = state.go_generation;
                    let session_token = lifetime_token.child();
                    let (tx, rx) = watch::channel(None::<bool>);
                    state.go_session_token = Some(session_token.clone());
                    state.go_start_rx = Some(rx.clone());

                    let core = self.clone();
                    let task_token = session_token.clone();
                    let handle = tokio::spawn(async move {
                        let ok = core
                            .start_go_session_core_async(session_gen, config, task_token)
                            .await;
                        let _ = tx.send_replace(Some(ok));
                    });
                    state.go_start_handle = Some(handle);
                    Some(rx)
                }
            };
            drop(permit);

            if let Some(rx) = wait_rx {
                return match wait_go_start_result(rx, ct.as_ref(), lifetime.as_ref()).await {
                    Some(value) => value,
                    None => false,
                };
            }
        }
    }

    async fn start_go_session_core_async(
        self: &Arc<Self>,
        session_gen: i64,
        config: AppConfig,
        session_token: CancellationToken,
    ) -> bool {
        if go_session_stale(self, &session_token, session_gen) {
            return false;
        }

        let mut host = SendWrapper::new(WifiDirectGoHost::new());
        let credentials = tokio::select! {
            result = SendFuture(Box::pin(host.start_async(GO_START_TIMEOUT))) => match result {
                Ok(credentials) => credentials,
                Err(error) => {
                    startup_log_write("rx_go_start_err:RadioException");
                    host.dispose();
                    return false;
                }
            },
            _ = session_token.cancelled() => {
                host.dispose();
                return false;
            }
        };

        if go_session_stale(self, &session_token, session_gen) {
            host.dispose();
            return false;
        }

        startup_log_write(&format!("go_backend:{}", host.active_backend()));

        let Ok(ipv4) = credentials.ipv4().parse::<Ipv4Addr>() else {
            host.dispose();
            return false;
        };
        let listener = match TcpListener::bind(SocketAddr::new(IpAddr::V4(ipv4), 0)).await {
            Ok(listener) => Arc::new(listener),
            Err(error) => {
                startup_log_write(&format!("rx_go_start_err:{:?}", error.kind()));
                host.dispose();
                return false;
            }
        };

        let started = {
            let mut state = self.lock_state();
            if go_session_stale(self, &session_token, session_gen) {
                drop(state);
                host.dispose();
                return false;
            }
            state.go_host = Some(host);
            state.go_credentials = Some(credentials);
            state.control_listener = Some(listener.clone());
            state.last_go_activity_ms = now_ms();

            let accept_core = self.clone();
            let accept_token = session_token.clone();
            let accept_config = config.clone();
            let accept_listener = listener.clone();
            state.accept_task = Some(tokio::spawn(async move {
                accept_core
                    .accept_loop_async(accept_listener, accept_config, session_gen, accept_token)
                    .await;
            }));

            let watchdog_core = self.clone();
            let watchdog_token = session_token.clone();
            state.watchdog_task = Some(tokio::spawn(async move {
                watchdog_core
                    .go_idle_watchdog_loop(session_gen, watchdog_token)
                    .await;
            }));
            true
        };

        if started {
            let mut state = self.lock_state();
            if state.go_generation == session_gen {
                state.go_start_rx = None;
                state.go_start_handle = None;
            }
            true
        } else {
            let mut state = self.lock_state();
            if state.go_generation == session_gen {
                state.go_start_rx = None;
                state.go_start_handle = None;
                state.go_session_token = None;
            }
            false
        }
    }

    // ---- inbound TCP control connections ---------------------------------

    async fn accept_loop_async(
        self: &Arc<Self>,
        listener: Arc<TcpListener>,
        config: AppConfig,
        go_generation: i64,
        ct: CancellationToken,
    ) {
        loop {
            if ct.is_cancelled() {
                return;
            }
            let accepted = tokio::select! {
                result = listener.accept() => result,
                _ = ct.cancelled() => return,
            };
            match accepted {
                Ok((stream, _remote)) => {
                    {
                        let mut state = self.lock_state();
                        state.active_control_connections += 1;
                    }
                    self.touch_go_activity();
                    let core = self.clone();
                    let connection_config = config.clone();
                    let connection_token = ct.clone();
                    tokio::spawn(async move {
                        core.handle_control_connection_async(
                            stream,
                            connection_config,
                            go_generation,
                            connection_token,
                        )
                        .await;
                    });
                    startup_log_write("rx_tcp_accepted");
                }
                Err(_) => return,
            }
        }
    }

    async fn handle_control_connection_async(
        self: &Arc<Self>,
        stream: TcpStream,
        config: AppConfig,
        go_generation: i64,
        ct: CancellationToken,
    ) {
        let result: Result<(), ServiceEngineError> = async {
            let remote = stream.peer_addr()?;
            if !remote.ip().is_ipv4() {
                return Ok(());
            }
            let mut channel = TcpControlChannel::new(stream)?;
            let mut channel_query_replied = false;

            for _index in 0..8 {
                if ct.is_cancelled() {
                    break;
                }
                let raw = channel.read_async(&ct).await?;
                let frame = decode_control_frame(&raw)?;
                self.touch_go_activity();

                if frame.header == 33 {
                    startup_log_write("rx_ap_disconnect");
                    self.schedule_advertising_refresh();
                    self.schedule_go_shutdown_after_transfer(go_generation);
                    break;
                }

                if frame.header == 4 {
                    self.handle_socket_request_async(&mut channel, &raw, &config, &ct)
                        .await?;
                    continue;
                }

                if frame.header != 0
                    || frame.metadata.kind != 0
                    || !frame.metadata.body.is_empty()
                {
                    return Err(ServiceEngineError::Protocol(ProtocolError::unsupported(
                        "Only the captured plaintext TCP channel query is supported",
                    )));
                }

                if channel_query_replied {
                    return Err(ServiceEngineError::Protocol(ProtocolError::unsupported(
                        "Repeated TCP channel query",
                    )));
                }

                let summary6 = {
                    let state = self.lock_state();
                    state.summary6.clone().ok_or_else(|| {
                        ServiceEngineError::InvalidOperation(
                            "Local summary is not loaded.".to_string(),
                        )
                    })?
                };
                let reply = build_tcp_channel_response(&frame, &summary6)?;
                channel.write_async(&reply, &ct).await?;
                channel_query_replied = true;
                startup_log_write("rx_tcp_query_ok");
                self.raise_status("TCP 通道查询已应答");
            }
            Ok(())
        }
        .await;

        if let Err(error) = result {
            if !error.is_cancelled() && !ct.is_cancelled() {
                startup_log_write(&format!(
                    "rx_err:{}:{}",
                    error.type_name(),
                    error.message()
                ));
                self.raise_status(&format!("控制连接结束: {}", safe_code_receive(&error)));
            }
        }

        {
            let mut state = self.lock_state();
            if state.active_control_connections > 0 {
                state.active_control_connections -= 1;
            }
        }
        self.touch_go_activity();
        self.schedule_go_shutdown_after_transfer(go_generation);
    }

    async fn handle_socket_request_async(
        self: &Arc<Self>,
        channel: &mut TcpControlChannel,
        raw: &[u8],
        config: &AppConfig,
        ct: &CancellationToken,
    ) -> Result<(), ServiceEngineError> {
        let auth3 = {
            let state = self.lock_state();
            state.auth3.clone().ok_or_else(|| {
                ServiceEngineError::InvalidOperation("Auth3 is not loaded.".to_string())
            })?
        };
        let request = {
            let responder =
                SocketRequestResponder::with_options(auth3.clone(), None, None, true)?;
            responder.consume_request(raw)?
        };

        let tag = String::from_utf8_lossy(&request.tag);
        let is_command = if tag == "DTCP:Cmd" {
            true
        } else if tag == "DTCP:Data" {
            false
        } else {
            return Err(ServiceEngineError::Protocol(ProtocolError::unsupported(
                "Socket request tag is not DTCP:Cmd or DTCP:Data",
            )));
        };

        startup_log_write(if is_command {
            "rx_socket_cmd"
        } else {
            "rx_socket_data"
        });

        let batch = if is_command {
            self.replace_active_batch()
        } else {
            self.get_active_batch().ok_or_else(|| {
                ServiceEngineError::Protocol(ProtocolError::unsupported(
                    "DTCP:Data arrived before DTCP:Cmd",
                ))
            })?
        };

        let listener = self.create_channel_listener_async().await?;
        let port = listener.local_addr()?.port() as i32;

        let accept_core = self.clone();
        let accept_token = ct.clone();
        let accept_config = config.clone();
        let accept_batch = batch.clone();
        let handle = tokio::spawn(async move {
            accept_core
                .accept_channel_async(
                    listener,
                    is_command,
                    accept_batch,
                    accept_config,
                    accept_token,
                )
                .await;
        });
        {
            let mut state = self.lock_state();
            state.channel_tasks.push(handle);
        }

        let ready = {
            let responder = SocketRequestResponder::with_options(auth3, None, None, true)?;
            responder.build_ready_reply(&request, port, "plaintext")?
        };
        channel.write_async(&ready, ct).await?;
        self.raise_status(if is_command {
            "DTCP 命令端口已下发"
        } else {
            "DTCP 数据端口已下发"
        });
        Ok(())
    }

    async fn create_channel_listener_async(
        &self,
    ) -> Result<Arc<TcpListener>, ServiceEngineError> {
        let credentials = {
            let state = self.lock_state();
            state.go_credentials.clone().ok_or_else(|| {
                ServiceEngineError::InvalidOperation(
                    "The Wi-Fi Direct GO is not running.".to_string(),
                )
            })?
        };
        let ipv4: Ipv4Addr = credentials.ipv4().parse().map_err(|_| {
            ServiceEngineError::InvalidOperation("The GO IPv4 address is invalid.".to_string())
        })?;
        let listener = Arc::new(
            TcpListener::bind(SocketAddr::new(IpAddr::V4(ipv4), 0)).await?,
        );
        {
            let mut state = self.lock_state();
            state.channel_listeners.push(listener.clone());
        }
        Ok(listener)
    }

    // ---- inbound business channels ---------------------------------------

    async fn accept_channel_async(
        self: &Arc<Self>,
        listener: Arc<TcpListener>,
        is_command: bool,
        batch: Arc<ActiveBatch>,
        config: AppConfig,
        ct: CancellationToken,
    ) {
        let run = async {
            let accepted = tokio::select! {
                result = tokio::time::timeout(CHANNEL_ACCEPT_TIMEOUT, listener.accept()) => match result {
                    Ok(Ok(value)) => value,
                    Ok(Err(err)) => return Err(ServiceEngineError::from(err)),
                    Err(_) => return Err(ServiceEngineError::Cancelled),
                },
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            };
            let (stream, _remote) = accepted;
            startup_log_write(if is_command {
                "rx_dtcp_cmd_accepted"
            } else {
                "rx_dtcp_data_accepted"
            });

            if is_command {
                self.run_command_channel_async(stream, batch.clone(), &ct)
                    .await
            } else {
                self.run_data_channel_async(stream, batch.clone(), &config, &ct)
                    .await
            }
        };

        let result = tokio::select! {
            result = run => result,
            _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
        };

        if let Err(error) = result {
            batch.cancel();
            if !error.is_cancelled()
                && !matches!(error, ServiceEngineError::Timeout(_))
                && !ct.is_cancelled()
            {
                let detail = match &error {
                    ServiceEngineError::Dtcp(dtcp_error) => {
                        format!(":{}", dtcp_error.message())
                    }
                    ServiceEngineError::Dfile(dfile_error) => {
                        format!(":{}", dfile_error.message())
                    }
                    _ => String::new(),
                };
                startup_log_write(&format!("rx_err:{}{}", error.type_name(), detail));
                self.raise_status(&format!("接收通道失败: {}", safe_code_receive(&error)));
            }
        }

        {
            let mut state = self.lock_state();
            state
                .channel_listeners
                .retain(|candidate| !Arc::ptr_eq(candidate, &listener));
        }
        drop(listener);
    }

    async fn run_command_channel_async(
        self: &Arc<Self>,
        stream: TcpStream,
        batch: Arc<ActiveBatch>,
        ct: &CancellationToken,
    ) -> Result<(), ServiceEngineError> {
        let mut receiver = DtcpCommandReceiver::with_read_timeout(stream, DTCP_READ_TIMEOUT_MS);
        receiver.respond_version(dtcp::DTCP_VERSION_600_LINE).await?;
        startup_log_write("rx_dtcp_ver_ok");
        let session = receiver.send_session(Some(&build_session_token())).await?;
        startup_log_write("rx_dtcp_sess_sent");
        batch.session.try_set(session);
        self.raise_status("DTCP 命令通道已建立，等待文件预览");

        let _preview = batch
            .preview
            .wait_with_timeout(PREVIEW_WAIT_TIMEOUT, ct)
            .await?;

        receiver.acknowledge_preview().await?;
        startup_log_write("rx_dtcp_confirm");
        receiver.receive_dfile_request().await?;
        let udp_port = batch
            .udp_port
            .wait_with_timeout(UDP_PORT_WAIT_TIMEOUT, ct)
            .await?;
        receiver.send_dfile_negotiate(udp_port).await?;
        receiver.send_dfile_start_ok().await?;
        startup_log_write("rx_dfile_negotiated");
        self.raise_status("DFile 接收已应答，等待数据传输");

        let _dfile = batch.dfile.wait(ct).await?;

        receiver.send_dfile_percent100().await?;
        let _ = receiver.send_dfile_finish_ok().await;
        receiver.try_respond_to_peer_finish(1500).await;
        self.raise_status("已发送 DfilePercent#100");

        // The batch itself is finalized on disk; closing the stream when the
        // sender is dropped provides the best-effort half-close.
        self.clear_batch(&batch);
        Ok(())
    }

    async fn run_data_channel_async(
        self: &Arc<Self>,
        stream: TcpStream,
        batch: Arc<ActiveBatch>,
        config: &AppConfig,
        ct: &CancellationToken,
    ) -> Result<(), ServiceEngineError> {
        let credentials = {
            let state = self.lock_state();
            state.go_credentials.clone().ok_or_else(|| {
                ServiceEngineError::InvalidOperation(
                    "The Wi-Fi Direct GO is not running.".to_string(),
                )
            })?
        };
        let ipv4: Ipv4Addr = credentials.ipv4().parse().map_err(|_| {
            ServiceEngineError::InvalidOperation("The GO IPv4 address is invalid.".to_string())
        })?;
        let udp = UdpSocket::bind(SocketAddr::new(IpAddr::V4(ipv4), 0)).await?;
        let udp_port = udp.local_addr()?.port() as i32;
        batch.udp_port.try_set(udp_port);

        let session = batch
            .session
            .wait_with_timeout(PREVIEW_WAIT_TIMEOUT, ct)
            .await?;

        let mut data_receiver = DtcpDataReceiver::with_read_timeout(stream, DTCP_READ_TIMEOUT_MS);
        let frame = data_receiver.receive_preview(Some(&session)).await?;
        batch.preview.try_set(frame.preview);
        self.raise_status("已收到文件预览，开始自动接收全部文件");

        let target_directory = config.save_directory.clone();
        std::fs::create_dir_all(&target_directory)?;
        let mut receiver =
            DfileUdpReceiver::new(udp, &target_directory, DFILE_READ_TIMEOUT_MS, 5000)?;
        let result = receiver.receive_files().await?;
        batch.dfile.try_set(result.clone());
        self.publish_batch(result);
        Ok(())
    }

    fn publish_batch(self: &Arc<Self>, result: DfileReceiveResult) {
        startup_log_write("rx_dfile_done");
        self.touch_go_activity();
        self.schedule_advertising_refresh();
        let generation = self.lock_state().go_generation;
        self.schedule_go_shutdown_after_transfer(generation);

        let batch = received_batch_from_result(&result);
        self.raise_status(&format!("已自动接收 {} 个文件", batch.file_count));

        let handler = self.lock_state().on_files_received.clone();
        if let Some(handler) = handler {
            let payload = batch.clone();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                handler(payload)
            }));
        }
    }

    // ---- batch / listener bookkeeping ------------------------------------

    fn replace_active_batch(&self) -> Arc<ActiveBatch> {
        let batch = Arc::new(ActiveBatch::new());
        let previous = {
            let mut state = self.lock_state();
            state.active_batch.replace(batch.clone())
        };
        if let Some(previous) = previous {
            previous.cancel();
        }
        batch
    }

    fn get_active_batch(&self) -> Option<Arc<ActiveBatch>> {
        self.lock_state().active_batch.clone()
    }

    fn clear_batch(&self, batch: &Arc<ActiveBatch>) {
        let mut state = self.lock_state();
        if state
            .active_batch
            .as_ref()
            .map(|current| Arc::ptr_eq(current, batch))
            .unwrap_or(false)
        {
            state.active_batch = None;
        }
    }

    // ---- teardown --------------------------------------------------------

    fn schedule_go_shutdown_after_transfer(self: &Arc<Self>, generation: i64) {
        let Some(token) = self.lock_state().lifetime.clone() else {
            return;
        };
        let core = self.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(POST_TRANSFER_GO_GRACE) => {}
                _ = token.cancelled() => return,
            }

            let should_stop = {
                let state = core.lock_state();
                if !state.running || state.disposed {
                    false
                } else if state.go_generation != generation {
                    false
                } else if state.active_control_connections != 0 {
                    false
                } else if state.active_batch.is_some() {
                    false
                } else {
                    now_ms() - state.last_go_activity_ms >= POST_TRANSFER_GO_GRACE_MS
                }
            };
            if !should_stop {
                return;
            }
            core.stop_go_session_async(generation, "transfer_done").await;
        });
    }

    async fn go_idle_watchdog_loop(
        self: &Arc<Self>,
        generation: i64,
        session_ct: CancellationToken,
    ) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = session_ct.cancelled() => return,
            }
            if session_ct.is_cancelled() {
                return;
            }
            let action = {
                let state = self.lock_state();
                if state.go_generation != generation || !state.running || state.disposed {
                    2
                } else if state.active_control_connections != 0 || state.active_batch.is_some() {
                    1
                } else if now_ms() - state.last_go_activity_ms < GO_IDLE_TIMEOUT_MS {
                    1
                } else {
                    0
                }
            };
            if action == 2 {
                return;
            }
            if action == 1 {
                continue;
            }
            self.stop_go_session_async(generation, "idle_timeout").await;
            return;
        }
    }

    async fn stop_go_session_async(self: &Arc<Self>, expected_generation: i64, reason: &str) {
        let force = expected_generation < 0;
        let _permit = match self.go_gate.acquire().await {
            Ok(permit) => permit,
            Err(_) => return,
        };

        let taken = {
            let mut state = self.lock_state();
            if !force {
                if state.go_generation != expected_generation
                    || state.active_control_connections != 0
                    || state.active_batch.is_some()
                    || !(state.go_host.is_some()
                        || state.control_listener.is_some()
                        || state.go_start_rx.is_some())
                {
                    return;
                }
            }

            let had_session = state.go_host.is_some()
                || state.control_listener.is_some()
                || state.go_start_rx.is_some()
                || state.go_session_token.is_some();
            if !had_session {
                return;
            }

            state.go_generation += 1;

            (
                state.go_session_token.take(),
                state.go_start_handle.take(),
                state.accept_task.take(),
                state.watchdog_task.take(),
                state.control_listener.take(),
                state.go_host.take(),
                std::mem::take(&mut state.channel_listeners),
                std::mem::take(&mut state.channel_tasks),
            )
        };

        let (
            mut session_token,
            start_handle,
            accept_task,
            watchdog_task,
            control_listener,
            mut host,
            channel_listeners,
            channel_tasks,
        ) = taken;

        if let Some(token) = session_token.as_ref() {
            token.cancel();
        }
        drop(control_listener);
        if let Some(task) = accept_task.as_ref() {
            task.abort();
        }
        for listener in channel_listeners {
            drop(listener);
        }
        for task in &channel_tasks {
            task.abort();
        }
        if let Some(host) = host.as_mut() {
            host.stop();
            host.dispose();
        }

        let mut wait_tasks: Vec<JoinHandle<()>> = Vec::new();
        if let Some(task) = accept_task {
            wait_tasks.push(task);
        }
        if !reason.eq("idle_timeout") {
            if let Some(task) = watchdog_task {
                wait_tasks.push(task);
            }
        }
        if let Some(task) = start_handle {
            wait_tasks.push(task);
        }
        if !wait_tasks.is_empty() {
            let wait = async {
                for task in wait_tasks {
                    let _ = task.await;
                }
            };
            let _ = tokio::time::timeout(Duration::from_secs(3), wait).await;
        }
        for task in channel_tasks {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }

        session_token.take();
        drop(host);

        startup_log_write(&format!("rx_go_stopped:{}", reason));
        let (running, disposed) = {
            let state = self.lock_state();
            (state.running, state.disposed)
        };
        if running && !disposed {
            self.raise_status("正在接收（自动接收全部入站分享）");
        }
    }

    // ---- helpers ---------------------------------------------------------

    async fn advertising_keepalive_loop(self: &Arc<Self>, ct: CancellationToken) {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(ADVERTISING_KEEPALIVE_INTERVAL) => {}
                _ = ct.cancelled() => return,
            }
            if ct.is_cancelled() {
                return;
            }
            {
                let state = self.lock_state();
                if !state.running || state.disposed {
                    return;
                }
                if state.active_batch.is_some() {
                    continue;
                }
            }

            let permit = match self.lifecycle.try_acquire() {
                Ok(permit) => permit,
                Err(_) => continue,
            };
            let should_return = {
                let mut state = self.lock_state();
                if !state.running || state.disposed || state.last_adv_config.is_none() {
                    true
                } else if state.active_batch.is_some() {
                    false
                } else {
                    let config = state.last_adv_config.clone().expect("adv config present");
                    let kept_alive = state
                        .advertiser
                        .as_mut()
                        .map(|advertiser| advertiser.try_keepalive())
                        .unwrap_or(false);
                    if kept_alive {
                        false
                    } else {
                        if let Some(mut old) = state.advertiser.take() {
                            old.dispose();
                        }
                        let mut next = SendWrapper::new(AdaptiveBleAdvertiser::new());
                        if next.start(&config).is_ok() {
                            state.advertiser = Some(next);
                            startup_log_write("rx_adv_keepalive_rebuilt");
                        }
                        false
                    }
                }
            };
            drop(permit);
            if should_return {
                return;
            }
        }
    }

    fn schedule_advertising_refresh(self: &Arc<Self>) {
        let core = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let permit = match core.lifecycle.try_acquire() {
                Ok(permit) => permit,
                Err(_) => return,
            };
            {
                let mut state = core.lock_state();
                if !state.running || state.disposed || state.last_adv_config.is_none() {
                    return;
                }
                let config = state.last_adv_config.clone().expect("adv config present");
                let kept_alive = state
                    .advertiser
                    .as_mut()
                    .map(|advertiser| advertiser.try_keepalive())
                    .unwrap_or(false);
                if kept_alive {
                    startup_log_write("rx_adv_refreshed");
                } else {
                    if let Some(mut old) = state.advertiser.take() {
                        old.dispose();
                    }
                    let mut next = SendWrapper::new(AdaptiveBleAdvertiser::new());
                    if next.start(&config).is_ok() {
                        state.advertiser = Some(next);
                        startup_log_write("rx_adv_refreshed");
                    }
                }
            }
            drop(permit);
        });
    }
}

fn go_session_stale(core: &Arc<ReceiveCore>, token: &CancellationToken, session_gen: i64) -> bool {
    if token.is_cancelled() {
        return true;
    }
    let state = core.lock_state();
    state.go_generation != session_gen || !state.running || state.disposed
}

async fn wait_go_start_result(
    mut rx: watch::Receiver<Option<bool>>,
    ct: Option<&CancellationToken>,
    lifetime: Option<&CancellationToken>,
) -> Option<bool> {
    loop {
        let current = {
            let borrow = rx.borrow_and_update();
            *borrow
        };
        if let Some(value) = current {
            return Some(value);
        }
        let changed = rx.changed();
        tokio::pin!(changed);
        tokio::select! {
            result = &mut changed => {
                if result.is_err() {
                    return None;
                }
            }
            _ = async {
                match ct {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => return None,
            _ = async {
                match lifetime {
                    Some(token) => token.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => return None,
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn random_bytes(length: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut buffer);
    buffer
}

fn build_session_token() -> Vec<u8> {
    let value = 1000 + (rand::random::<u32>() % 9000);
    value.to_string().into_bytes()
}

fn is_initial_query(frame: &CcmpControlFrame) -> bool {
    if frame.header != 0 || frame.metadata.kind != 0 || !frame.metadata.body.is_empty() {
        return false;
    }
    match control_crypto::decode_records(&frame.payload) {
        Ok(records) => {
            let kinds: HashSet<i32> = records.iter().map(|record| record.kind).collect();
            kinds.contains(&1) && kinds.contains(&3) && kinds.contains(&5)
        }
        Err(_) => false,
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn is_hex(value: &[u8]) -> bool {
    value
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'A'..=b'F').contains(byte) || (b'a'..=b'f').contains(byte))
}

/// Builds the plaintext header-0 TCP channel response (records 2/4/6).
pub fn build_tcp_channel_response(
    request: &CcmpControlFrame,
    summary6: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if request.header != 0 || request.metadata.kind != 0 || !request.metadata.body.is_empty() {
        return Err(ProtocolError::unsupported(
            "TCP channel request must use plaintext header 0",
        ));
    }

    let incoming = control_crypto::decode_records(&request.payload).map_err(|_| {
        ProtocolError::unsupported("Malformed TCP channel query records")
    })?;

    let version = incoming.iter().find(|record| record.kind == 1);
    let peer_summary = incoming.iter().find(|record| record.kind == 3);
    let encryption = incoming.iter().find(|record| record.kind == 5);
    let (Some(version), Some(peer_summary), Some(encryption)) =
        (version, peer_summary, encryption)
    else {
        return Err(ProtocolError::unsupported(
            "TCP channel query missing required 1/3/5 records",
        ));
    };

    if version.body.len() != 1
        || !(0x01..=0x06).contains(&version.body[0])
        || encryption.body.len() != 1
        || encryption.body[0] > 0x02
    {
        return Err(ProtocolError::unsupported(format!(
            "TCP version({}) or enc({}) unsupported",
            hex_upper(&version.body),
            hex_upper(&encryption.body)
        )));
    }

    let summary_text = &peer_summary.body;
    let valid_summary = (summary_text.len() == 13
        && summary_text[12] == 0x00
        && is_hex(&summary_text[..12]))
        || (summary_text.len() == 12 && is_hex(summary_text));
    if !valid_summary {
        return Err(ProtocolError::unsupported(format!(
            "TCP peer summary malformed (len={})",
            summary_text.len()
        )));
    }

    let reply_encryption = encryption.body[0];
    let reply = vec![
        CcmpFrame::new(2, vec![0x01]),
        CcmpFrame::new(4, hex_upper(summary6).into_bytes()),
        CcmpFrame::new(6, vec![reply_encryption]),
    ];
    let payload = control_crypto::join_frames(&reply)?;
    encode_control_frame(&CcmpControlFrame::new(
        0,
        CcmpFrame::new(0, Vec::<u8>::new()),
        payload,
    ))
}

fn safe_code_receive(error: &ServiceEngineError) -> String {
    match error {
        ServiceEngineError::Radio(radio) => {
            format!("radio_{}", radio.reason().as_str().to_lowercase())
        }
        ServiceEngineError::Protocol(ProtocolError::Unsupported(_)) => {
            "protocol_rejected".to_string()
        }
        ServiceEngineError::Protocol(ProtocolError::Ccmp(_))
        | ServiceEngineError::Protocol(ProtocolError::Incomplete(_)) => {
            "protocol_invalid".to_string()
        }
        ServiceEngineError::Protocol(ProtocolError::Crypto(_)) => "crypto_failed".to_string(),
        ServiceEngineError::Dfile(_) => "dfile_failed".to_string(),
        ServiceEngineError::Dtcp(_) => "dtcp_failed".to_string(),
        ServiceEngineError::Network(_) => "network_failed".to_string(),
        ServiceEngineError::Cancelled | ServiceEngineError::Timeout(_) => "timeout".to_string(),
        _ => "internal_error".to_string(),
    }
}

/// Background phone -> PC auto-receiver.
pub struct ShareReceiveEngine {
    core: Arc<ReceiveCore>,
}

impl Default for ShareReceiveEngine {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ShareReceiveEngine {
    pub fn new(data_directory: Option<&str>) -> Self {
        Self {
            core: Arc::new(ReceiveCore::new(data_directory)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.core.lock_state().running
    }

    pub fn status_text(&self) -> String {
        self.core.lock_state().status_text.clone()
    }

    pub fn set_on_files_received<F>(&self, handler: F)
    where
        F: Fn(ReceivedBatchResult) + Send + Sync + 'static,
    {
        self.core.lock_state().on_files_received = Some(Arc::new(handler));
    }

    pub fn set_on_status_changed<F>(&self, handler: F)
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        self.core.lock_state().on_status_changed = Some(Arc::new(handler));
    }

    /// Loads the local identity, Auth3 key and Bluetooth MAC, then starts the
    /// passive advertisement and auto-receive loop.
    pub async fn start_async(
        &self,
        config: &AppConfig,
        ct: &CancellationToken,
    ) -> Result<(), ServiceEngineError> {
        self.core.start_async(config, ct).await
    }

    /// Stops advertising/listeners and releases every owned resource.
    pub async fn stop_async(&self) -> Result<(), ServiceEngineError> {
        self.core.stop_async().await
    }

    pub async fn dispose_async(&self) -> Result<(), ServiceEngineError> {
        self.core.dispose_async().await
    }

    /// Best-effort synchronous teardown.
    pub fn dispose(&self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let core = self.core.clone();
            let _ = handle.spawn(async move {
                let _ = core.dispose_async().await;
            });
        } else if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            let _ = runtime.block_on(self.core.dispose_async());
        }
    }
}

impl Drop for ShareReceiveEngine {
    fn drop(&mut self) {
        let mut state = self.core.lock_state();
        if let Some(lifetime) = state.lifetime.take() {
            lifetime.cancel();
        }
        if let Some(batch) = state.active_batch.take() {
            batch.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    fn request_with_records(records: Vec<CcmpFrame>) -> CcmpControlFrame {
        let payload = control_crypto::join_frames(&records).unwrap();
        CcmpControlFrame::new(0, CcmpFrame::new(0, Vec::<u8>::new()), payload)
    }

    fn query_frames(version: u8, summary: &[u8], encryption: u8) -> Vec<CcmpFrame> {
        vec![
            CcmpFrame::new(1, vec![version]),
            CcmpFrame::new(3, summary.to_vec()),
            CcmpFrame::new(5, vec![encryption]),
        ]
    }

    #[test]
    fn tcp_channel_response_builds_records_2_4_6() {
        let summary_body = [b"0123456789AB".as_slice(), &[0u8]].concat();
        let request = request_with_records(query_frames(0x05, &summary_body, 0x02));
        let local_summary = [0x01u8, 0x23, 0x45, 0x67, 0x89, 0xab];
        let response = build_tcp_channel_response(&request, &local_summary).unwrap();
        let frame = decode_control_frame(&response).unwrap();
        assert_eq!(frame.header, 0);
        assert_eq!(frame.metadata.kind, 0);
        assert!(frame.metadata.body.is_empty());
        let records = control_crypto::decode_records(&frame.payload).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].kind, 2);
        assert_eq!(records[0].body, vec![0x01]);
        assert_eq!(records[1].kind, 4);
        assert_eq!(records[1].body, b"0123456789AB".to_vec());
        assert_eq!(records[2].kind, 6);
        assert_eq!(records[2].body, vec![0x02]);
    }

    #[test]
    fn tcp_channel_response_accepts_unterminated_summary_and_echoes_encryption() {
        let request = request_with_records(query_frames(0x01, b"ABCDEF012345", 0x01));
        let response = build_tcp_channel_response(&request, &[0u8; 6]).unwrap();
        let frame = decode_control_frame(&response).unwrap();
        let records = control_crypto::decode_records(&frame.payload).unwrap();
        assert_eq!(records[1].body, b"000000000000".to_vec());
        assert_eq!(records[2].body, vec![0x01]);
    }

    #[test]
    fn tcp_channel_response_rejects_malformed_queries() {
        let missing = request_with_records(vec![
            CcmpFrame::new(1, vec![0x05]),
            CcmpFrame::new(3, b"0123456789AB".to_vec()),
        ]);
        assert!(build_tcp_channel_response(&missing, &[0u8; 6]).is_err());

        let bad_summary = request_with_records(query_frames(0x05, b"NOTHEX", 0x02));
        assert!(build_tcp_channel_response(&bad_summary, &[0u8; 6]).is_err());

        let bad_version = request_with_records(query_frames(0x09, b"0123456789AB", 0x02));
        assert!(build_tcp_channel_response(&bad_version, &[0u8; 6]).is_err());
    }

    #[test]
    fn initial_query_requires_plain_header_and_1_3_5_records() {
        let valid = request_with_records(query_frames(0x05, b"0123456789AB", 0x02));
        assert!(is_initial_query(&valid));

        let mut wrong_header = valid.clone();
        wrong_header.header = 4;
        assert!(!is_initial_query(&wrong_header));

        let incomplete = request_with_records(vec![
            CcmpFrame::new(1, vec![0x05]),
            CcmpFrame::new(3, b"0123456789AB".to_vec()),
        ]);
        assert!(!is_initial_query(&incomplete));
    }

    #[test]
    fn session_token_is_four_decimal_digits() {
        for _ in 0..32 {
            let token = build_session_token();
            assert_eq!(token.len(), 4);
            assert!(token.iter().all(|byte| byte.is_ascii_digit()));
            let value: u32 = String::from_utf8(token).unwrap().parse().unwrap();
            assert!((1000..10000).contains(&value));
        }
    }

    #[test]
    fn received_batch_result_sums_paths_and_sizes() {
        let result = DfileReceiveResult {
            trans_id: 7,
            files: vec![
                DfileReceivedFile {
                    final_path: "C:\\out\\a.bin".to_string(),
                    file_name: "a.bin".to_string(),
                    size: 10,
                    sha256_hex: String::new(),
                },
                DfileReceivedFile {
                    final_path: "C:\\out\\b.bin".to_string(),
                    file_name: "b.bin".to_string(),
                    size: 32,
                    sha256_hex: String::new(),
                },
            ],
            protocol_complete: true,
        };
        let batch = received_batch_from_result(&result);
        assert_eq!(batch.trans_id, 7);
        assert_eq!(batch.file_count, 2);
        assert_eq!(batch.total_bytes, 42);
        assert_eq!(batch.file_paths, vec!["C:\\out\\a.bin", "C:\\out\\b.bin"]);
    }

    #[tokio::test]
    async fn batch_slot_first_value_wins_and_cancel_only_when_unset() {
        let slot: BatchSlot<Vec<u8>> = BatchSlot::new();
        let ct = CancellationToken::new();
        slot.try_set(vec![1, 2, 3]);
        slot.try_set(vec![9]);
        assert_eq!(slot.wait(&ct).await.unwrap(), vec![1, 2, 3]);

        let cancelled: BatchSlot<i32> = BatchSlot::new();
        let wait_ct = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            cancelled.wait(&wait_ct).await,
            Err(ServiceEngineError::Cancelled)
        ));
        cancelled.try_set(5);
        assert!(matches!(
            cancelled.wait(&wait_ct).await,
            Err(ServiceEngineError::Cancelled)
        ));
    }

    #[tokio::test]
    async fn engine_state_transitions_and_errors() {
        let engine = ShareReceiveEngine::new(None);
        assert!(!engine.is_running());
        assert_eq!(engine.status_text(), "已停止");

        let statuses = Arc::new(StdMutex::new(Vec::<String>::new()));
        let captured = statuses.clone();
        engine.set_on_status_changed(move |text| {
            captured.lock().unwrap().push(text);
        });

        engine.stop_async().await.unwrap();
        assert!(!engine.is_running());
        assert_eq!(engine.status_text(), "已停止");
        assert_eq!(
            statuses.lock().unwrap().last().map(String::as_str),
            Some("已停止")
        );

        let config = AppConfig::default();
        let ct = CancellationToken::new();
        let err = engine.start_async(&config, &ct).await.unwrap_err();
        assert!(matches!(err, ServiceEngineError::InvalidOperation(_)));

        engine.dispose_async().await.unwrap();
        let err = engine.start_async(&config, &ct).await.unwrap_err();
        assert!(matches!(err, ServiceEngineError::ObjectDisposed(_)));
    }

    #[test]
    fn receive_safe_codes_cover_error_classes() {
        assert_eq!(
            safe_code_receive(&ServiceEngineError::Protocol(ProtocolError::unsupported("x"))),
            "protocol_rejected"
        );
        assert_eq!(
            safe_code_receive(&ServiceEngineError::Protocol(ProtocolError::ccmp("x"))),
            "protocol_invalid"
        );
        assert_eq!(
            safe_code_receive(&ServiceEngineError::Dfile(
                fenxiang_core::protocol::dfile::DfileError::protocol("x")
            )),
            "dfile_failed"
        );
        assert_eq!(
            safe_code_receive(&ServiceEngineError::Dtcp(
                fenxiang_core::protocol::dtcp::DtcpError::protocol("x")
            )),
            "dtcp_failed"
        );
        assert_eq!(
            safe_code_receive(&ServiceEngineError::Cancelled),
            "timeout"
        );
        assert_eq!(
            safe_code_receive(&ServiceEngineError::Internal("x".into())),
            "internal_error"
        );
    }
}
