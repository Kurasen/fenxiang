//! Port of `Fenxiang.App/Services/ShareSendEngine.cs`.
//!
//! PC -> phone share sender built on `fenxiang-core` and `fenxiang-radio`.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use fenxiang_core::auth::{AuthKeyBundle, AuthKeyLoader};
use fenxiang_core::config::{AppConfig, MAX_DEVICE_NAME_UTF8_BYTES};
use fenxiang_core::identity::LocalIdentityStore;
use fenxiang_core::protocol::ble_adv;
use fenxiang_core::protocol::ccmp::{
    decode_control_frame, encode_control_frame, ControlFrameDecoder,
};
use fenxiang_core::protocol::dfile::{self, DfileUdpSender};
use fenxiang_core::protocol::dtcp::{self, DtcpCommandSender, DtcpDataSender, PreviewFile};
use fenxiang_core::protocol::handshake::SendHandshake;
use fenxiang_core::protocol::p2p_codec;
use fenxiang_core::protocol::socket_exchange::{SocketRequestExchange, EA1_CANDIDATE_UNVERIFIED};
use fenxiang_core::protocol::ProtocolError;
use fenxiang_radio::adaptive_ble::AdaptiveBleAdvertiser;
use fenxiang_radio::ble_gatt_client::BleGattShareClient;
use fenxiang_radio::ble_scanner::{BleShareScanner, DiscoveredShareDevice};
use fenxiang_radio::bluetooth_adapter;
use fenxiang_radio::wifi_direct::WifiDirectGoHost;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

use crate::{startup_log_write, CancellationToken, ServiceEngineError};

const WAKE_DELAY: Duration = Duration::from_millis(400);
const DEFAULT_SCAN_TIMEOUT: Duration = Duration::from_secs(8);
const GO_START_TIMEOUT: Duration = Duration::from_secs(90);
const GATT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const BLE_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);
const TCP_ACCEPT_TIMEOUT: Duration = Duration::from_secs(60);
const DTCP_OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
const DTCP_600_FIXED_PORT_TIMEOUT: Duration = Duration::from_secs(30);
const DFILE_PERCENT_TIMEOUT: Duration = Duration::from_secs(300);

/// Redacted result of one PC -> phone send run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendResult {
    pub ok: bool,
    pub target_summary_hex: String,
    pub file_count: usize,
    pub total_bytes: i64,
    pub dfile_percent100: bool,
    pub stage: String,
    pub error_code: Option<String>,
}

impl SendResult {
    pub fn success(
        target_summary_hex: String,
        file_count: usize,
        total_bytes: i64,
    ) -> Self {
        Self {
            ok: true,
            target_summary_hex,
            file_count,
            total_bytes,
            dfile_percent100: true,
            stage: "done".to_string(),
            error_code: None,
        }
    }

    pub fn failure(
        target_summary_hex: String,
        file_count: usize,
        total_bytes: i64,
        dfile_percent100: bool,
        stage: &str,
        error_code: &str,
    ) -> Self {
        Self {
            ok: false,
            target_summary_hex,
            file_count,
            total_bytes,
            dfile_percent100,
            stage: stage.to_string(),
            error_code: Some(error_code.to_string()),
        }
    }
}

/// Validated files ready for a send run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedFiles {
    pub preview_files: Vec<PreviewFile>,
    pub resolved_paths: Vec<String>,
    pub total_bytes: i64,
}

struct SessionMaterial {
    identity: LocalIdentityStore,
    auth3: AuthKeyBundle,
    summary6: Vec<u8>,
}

struct TcpControlChannel<'a> {
    stream: &'a mut TcpStream,
    decoder: ControlFrameDecoder,
    pending: VecDeque<Vec<u8>>,
}

impl<'a> TcpControlChannel<'a> {
    fn new(stream: &'a mut TcpStream) -> Result<Self, ServiceEngineError> {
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

/// End-to-end PC -> phone share sender.
pub struct ShareSendEngine {
    data_directory: Option<String>,
}

impl Default for ShareSendEngine {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ShareSendEngine {
    pub fn new(data_directory: Option<&str>) -> Self {
        let data_directory = data_directory
            .filter(|value| !value.trim().is_empty())
            .map(|value| value.to_string());
        Self { data_directory }
    }

    pub fn data_directory(&self) -> Option<&str> {
        self.data_directory.as_deref()
    }

    /// Starts the active-wake advertisement, waits 0.4 s and returns every
    /// deduplicated device seen in the scan window.
    pub async fn discover_async(
        &self,
        config: &AppConfig,
        scan_timeout: Duration,
        ct: &CancellationToken,
    ) -> Result<Vec<DiscoveredShareDevice>, ServiceEngineError> {
        if scan_timeout.is_zero() {
            return Err(ServiceEngineError::ArgumentOutOfRange(
                "Scan window must be a positive duration (Parameter 'scanTimeout')".to_string(),
            ));
        }

        let material = self.load_material_async(config, ct).await?;
        let mut advertiser = AdaptiveBleAdvertiser::new();
        let advert = Self::build_advertisement(&material, config, true)?;
        advertiser.start(&advert)?;
        startup_log_write(&format!("tx_adv_backend:{}", advertiser.backend_name()));

        let result = async {
            tokio::select! {
                result = tokio::time::sleep(WAKE_DELAY) => result,
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            }
            let scanner = BleShareScanner::new();
            tokio::select! {
                result = scanner.scan_async(scan_timeout, true) => result.map_err(ServiceEngineError::from),
                _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
            }
        }
        .await;

        advertiser.stop();
        result
    }

    /// Sends one file batch to the selected phone.
    pub async fn send_files_async(
        &self,
        config: &AppConfig,
        file_paths: &[String],
        explicit_target: Option<&DiscoveredShareDevice>,
        on_status: Option<&(dyn Fn(&str) + Send + Sync)>,
        ct: &CancellationToken,
    ) -> Result<SendResult, ServiceEngineError> {
        let initial_summary = explicit_target
            .map(|target| target.summary_hex.clone())
            .unwrap_or_default();

        let prepared = match Self::prepare_files(file_paths) {
            Ok(value) => value,
            Err(_) => {
                return Ok(SendResult::failure(
                    initial_summary,
                    0,
                    0,
                    false,
                    "validate",
                    "file_invalid",
                ))
            }
        };

        let file_count = prepared.preview_files.len();
        let total_bytes = prepared.total_bytes;
        let resolved_paths = prepared.resolved_paths;
        let preview_files = prepared.preview_files;

        let mut stage = "prepare";
        let mut percent100 = false;
        let mut target_summary = initial_summary;

        let mut advertiser: Option<AdaptiveBleAdvertiser> = None;
        let mut go_host: Option<WifiDirectGoHost> = None;
        let mut gatt: Option<BleGattShareClient> = None;
        let mut listener: Option<tokio::net::TcpListener> = None;

        let run = async {
            emit(on_status, "加载本机身份、Auth3 与蓝牙地址");
            let material = self.load_material_async(config, ct).await?;
            let private_pkcs8 = material.identity.private_pkcs8();
            let public_spki = material.identity.public_spki();

            stage = "wake";
            let mut adv = AdaptiveBleAdvertiser::new();
            let advert = Self::build_advertisement(&material, config, true)?;
            adv.start(&advert)?;
            startup_log_write(&format!("tx_adv_backend:{}", adv.backend_name()));
            emit(on_status, "已启动 0e90 主动唤醒广播");
            advertiser = Some(adv);

            let target = if let Some(explicit) = explicit_target {
                target_summary = explicit.summary_hex.clone();
                explicit.clone()
            } else {
                stage = "scan";
                tokio::select! {
                    result = tokio::time::sleep(WAKE_DELAY) => result,
                    _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
                }
                let scanner = BleShareScanner::new();
                let devices = tokio::select! {
                    result = scanner.scan_async(DEFAULT_SCAN_TIMEOUT, true) => result.map_err(ServiceEngineError::from)?,
                    _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
                };
                let all_count = devices.len();
                let mut matches: Vec<DiscoveredShareDevice> = devices
                    .iter()
                    .filter(|device| device.has_fe35)
                    .cloned()
                    .collect();
                startup_log_write(&format!(
                    "tx_scan:fe35={},all={}",
                    matches.len(),
                    all_count
                ));
                if matches.is_empty() && all_count == 1 {
                    matches = devices.clone();
                }
                if matches.len() != 1 {
                    let code = if matches.is_empty() {
                        "target_not_found"
                    } else {
                        "target_ambiguous"
                    };
                    return Ok(SendResult::failure(
                        String::new(),
                        file_count,
                        total_bytes,
                        false,
                        "scan",
                        code,
                    ));
                }
                let selected = matches.remove(0);
                target_summary = selected.summary_hex.clone();
                emit(
                    on_status,
                    &format!("已选定唯一 FE35 目标 {}", target_summary),
                );
                selected
            };

            stage = "wifi_direct";
            emit(on_status, "并行启动 Wi-Fi Direct GO 与 BLE 连接");
            let mut host = WifiDirectGoHost::new();
            gatt = Some(BleGattShareClient::new());

            let (go_result, ble_result) = {
                let gatt_client = gatt.as_mut().expect("gatt client");
                let adv = advertiser.as_mut().expect("advertiser");
                tokio::join!(
                    async {
                        tokio::select! {
                            result = host.start_async(GO_START_TIMEOUT) => result.map_err(ServiceEngineError::from),
                            _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
                        }
                    },
                    async {
                        tokio::select! {
                            result = gatt_client.connect_device_async(&target, GATT_CONNECT_TIMEOUT) => result.map_err(ServiceEngineError::from)?,
                            _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
                        }
                        adv.stop();
                        emit(on_status, "BLE 已连接，唤醒广播已停止");
                        stage = "ble_handshake";
                        let mut handshake = SendHandshake::new(
                            &private_pkcs8,
                            &public_spki,
                            material.auth3.clone(),
                            &material.summary6,
                            true,
                            None,
                        )?;

                        let request = handshake.initial_query()?;
                        let reply = gatt_client
                            .exchange_async(&request, BLE_EXCHANGE_TIMEOUT)
                            .await?;
                        handshake.consume_initial_response(&reply)?;

                        let request = handshake.version_offer(Some(&[0x04]))?;
                        let reply = gatt_client
                            .exchange_async(&request, BLE_EXCHANGE_TIMEOUT)
                            .await?;
                        handshake.consume_version_response(&reply)?;

                        let request = handshake.local_public_key_message()?;
                        let reply = gatt_client
                            .exchange_async(&request, BLE_EXCHANGE_TIMEOUT)
                            .await?;
                        handshake.consume_peer_public(&reply)?;

                        let request = handshake.challenge_message()?;
                        let reply = gatt_client
                            .exchange_async(&request, BLE_EXCHANGE_TIMEOUT)
                            .await?;
                        handshake.consume_challenge_response(&reply)?;

                        let context32 = handshake.context32().ok_or_else(|| {
                            ServiceEngineError::Protocol(ProtocolError::unsupported(
                                "BLE handshake produced no context32",
                            ))
                        })?;
                        emit(on_status, "BLE 四步握手完成");
                        Ok::<Vec<u8>, ServiceEngineError>(context32)
                    }
                )
            };
            go_host = Some(host);
            let go = go_result?;
            let context32 = ble_result?;

            stage = "wifi_direct";
            startup_log_write(&format!(
                "go_backend:{}",
                go_host.as_ref().expect("go host").active_backend()
            ));
            stage = "tcp_listen";
            let local_ipv4: Ipv4Addr = go.ipv4().parse().map_err(|_| {
                ServiceEngineError::Argument("The GO IPv4 address is invalid".to_string())
            })?;
            let bound = tokio::net::TcpListener::bind(SocketAddr::new(
                IpAddr::V4(local_ipv4),
                0,
            ))
            .await?;
            let listener_port = bound.local_addr()?.port() as i32;
            listener = Some(bound);

            stage = "ble_p2p";
            let notify_request = p2p_codec::encode_notify_start_p2p_request(
                &material.summary6,
                &context32,
                &random_bytes(16),
            )?;
            let gc_reply = gatt
                .as_mut()
                .expect("gatt client")
                .exchange_async(&notify_request, BLE_EXCHANGE_TIMEOUT)
                .await?;
            if gc_reply.is_empty() {
                return Err(ServiceEngineError::Protocol(ProtocolError::unsupported(
                    "NotifyPeerToStartP2P received an empty GC reply",
                )));
            }
            let _ = looks_like_gc_reply(&gc_reply);

            let go_info_request = p2p_codec::encode_go_info_request(
                go.ssid().as_bytes(),
                go.passphrase().as_bytes(),
                go.mac6(),
                Some(go.ipv4()),
                go.channel() as i32,
                listener_port,
                &context32,
                &random_bytes(16),
            )?;
            gatt.as_mut()
                .expect("gatt client")
                .write_only_async(&go_info_request)
                .await?;
            emit(on_status, "GoInfo 已下发，等待手机接入 TCP");

            stage = "tcp_accept";
            let (mut control_stream, remote_addr) = tokio::select! {
                result = tokio::time::timeout(
                    TCP_ACCEPT_TIMEOUT,
                    listener.as_ref().expect("listener").accept(),
                ) => match result {
                    Ok(Ok(value)) => value,
                    Ok(Err(err)) => return Err(ServiceEngineError::from(err)),
                    Err(_) => return Err(ServiceEngineError::Timeout(
                        "The phone TCP accept timed out".to_string(),
                    )),
                },
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            };
            let peer_address = remote_addr.ip();
            if !peer_address.is_ipv4() {
                return Err(ServiceEngineError::Protocol(ProtocolError::unsupported(
                    "The phone TCP peer is not IPv4",
                )));
            }

            stage = "tcp_handshake";
            let mut channel = TcpControlChannel::new(&mut control_stream)?;
            let mut tcp_handshake = SendHandshake::new(
                &private_pkcs8,
                &public_spki,
                material.auth3.clone(),
                &material.summary6,
                true,
                None,
            )?;

            let request = tcp_handshake.initial_query()?;
            channel.write_async(&request, ct).await?;
            let reply = channel.read_async(ct).await?;
            tcp_handshake.consume_initial_response(&reply)?;

            let request = tcp_handshake.version_offer(Some(&[0x04]))?;
            channel.write_async(&request, ct).await?;
            let reply = channel.read_async(ct).await?;
            tcp_handshake.consume_version_response(&reply)?;

            let request = tcp_handshake.local_public_key_message()?;
            channel.write_async(&request, ct).await?;
            let reply = channel.read_async(ct).await?;
            tcp_handshake.consume_peer_public(&reply)?;

            let request = tcp_handshake.challenge_message()?;
            channel.write_async(&request, ct).await?;
            let reply = channel.read_async(ct).await?;
            tcp_handshake.consume_challenge_response(&reply)?;

            let tcp_context = tcp_handshake.context32().ok_or_else(|| {
                ServiceEngineError::Protocol(ProtocolError::unsupported(
                    "TCP handshake produced no context32",
                ))
            })?;
            emit(on_status, "TCP 四步握手完成");

            stage = "socket_ports";
            let cmd_port = open_business_port_async(
                &mut channel,
                &material.auth3,
                Some(&tcp_context),
                b"DTCP:Cmd",
                ct,
            )
            .await?;
            let data_port = open_business_port_async(
                &mut channel,
                &material.auth3,
                Some(&tcp_context),
                b"DTCP:Data",
                ct,
            )
            .await?;

            stage = "dtcp";
            let command_stream =
                connect_bound_tcp(local_ipv4, peer_address, cmd_port as u16).await?;
            let mut command = DtcpCommandSender::with_options(
                command_stream,
                true,
                dtcp::DTCP_VERSION_600_LINE,
                true,
                true,
                DTCP_OPERATION_TIMEOUT.as_millis() as i32,
            )?;
            command.exchange_version().await?;
            startup_log_write("tx_dtcp_ver");
            let session = command.receive_session().await?;
            startup_log_write("tx_dtcp_sess");

            let data_stream =
                connect_bound_tcp(local_ipv4, peer_address, data_port as u16).await?;

            let sanitized_name =
                AppConfig::sanitize_device_name(&config.device_name, MAX_DEVICE_NAME_UTF8_BYTES);
            let preview = dtcp::build_preview(
                sanitized_name.as_bytes(),
                &preview_files,
                None,
            )?;

            let mut data_sender = DtcpDataSender::new(data_stream, session)?;
            data_sender.send_preview(&preview).await?;
            startup_log_write("tx_dtcp_preview_sent");
            command.receive_preview_ok().await?;
            startup_log_write("tx_dtcp_preview_ok");
            command.receive_confirm().await?;
            startup_log_write("tx_dtcp_confirm");
            command.send_dfile_request().await?;
            let dfile_port = command.receive_start_ok().await?;
            if dfile_port != dtcp::DTCP_600_FIXED_DFILE_PORT {
                return Err(ServiceEngineError::Dtcp(
                    fenxiang_core::protocol::dtcp::DtcpError::protocol(
                        "DTCP-600 did not pin the DFile port to 63127",
                    ),
                ));
            }
            startup_log_write("tx_dtcp_start_ok");

            stage = "dfile";
            emit(on_status, "开始 DFile UDP 文件传输");
            let udp_socket = tokio::net::UdpSocket::bind(SocketAddr::new(
                IpAddr::V4(local_ipv4),
                0,
            ))
            .await?;
            udp_socket
                .connect(SocketAddr::new(peer_address, dfile_port as u16))
                .await?;
            let trace: Option<Box<dyn Fn(&str) + Send + Sync>> =
                Some(Box::new(|tag| startup_log_write(tag)));
            let mut dfile_sender = DfileUdpSender::new(
                udp_socket,
                &peer_address.to_string(),
                20000,
                trace,
            )?;
            let dfile = dfile_sender.send_files(&resolved_paths, 1).await?;
            if !dfile.protocol_complete {
                return Err(ServiceEngineError::Dfile(
                    dfile::DfileError::protocol("DFile batch did not complete"),
                ));
            }
            startup_log_write("tx_dfile_done");

            stage = "dfile_percent";
            emit(on_status, "等待手机确认 DfilePercent#100");
            command
                .wait_for_dfile_percent100(DFILE_PERCENT_TIMEOUT)
                .await?;
            percent100 = command.dfile_percent100_received();
            if !percent100 {
                return Err(ServiceEngineError::Dtcp(
                    fenxiang_core::protocol::dtcp::DtcpError::protocol(
                        "The phone did not report DfilePercent#100",
                    ),
                ));
            }
            startup_log_write("tx_percent_100");

            emit(on_status, "发送完成");
            Ok(SendResult::success(
                target_summary.clone(),
                file_count,
                total_bytes,
            ))
        };

        let outcome = tokio::select! {
            result = run => result,
            _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
        };

        if let Some(mut adv) = advertiser.take() {
            adv.stop();
            adv.dispose();
        }
        if let Some(mut client) = gatt.take() {
            client.dispose();
        }
        drop(listener.take());
        if let Some(mut host) = go_host.take() {
            host.dispose();
        }

        match outcome {
            Ok(result) => Ok(result),
            Err(ServiceEngineError::Cancelled) if ct.is_cancelled() => {
                Err(ServiceEngineError::Cancelled)
            }
            Err(err) => {
                let code = classify_error(&err);
                if matches!(
                    err,
                    ServiceEngineError::Dfile(_) | ServiceEngineError::Dtcp(_)
                ) {
                    startup_log_write(&format!(
                        "tx_err:{}:{}:{}",
                        stage,
                        err.type_name(),
                        err.message()
                    ));
                }
                emit(on_status, &format!("发送失败: {}", code));
                Ok(SendResult::failure(
                    target_summary,
                    file_count,
                    total_bytes,
                    percent100,
                    stage,
                    &code,
                ))
            }
        }
    }

    async fn load_material_async(
        &self,
        config: &AppConfig,
        ct: &CancellationToken,
    ) -> Result<SessionMaterial, ServiceEngineError> {
        let identity = LocalIdentityStore::load_or_create(self.data_directory.as_deref())?;
        let key_path = config
            .auth3_key_path
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                ServiceEngineError::InvalidOperation(
                    "No external Auth3 key file path is configured".to_string(),
                )
            })?;
        let auth3 = AuthKeyLoader::load_key_bundle(key_path)?;
        let mac6 = tokio::select! {
            result = bluetooth_adapter::get_local_bluetooth_mac6() => result?,
            _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
        };
        let summary6 = AuthKeyLoader::transform_summary(&mac6, &auth3)?;
        Ok(SessionMaterial {
            identity,
            auth3,
            summary6,
        })
    }

    fn build_advertisement(
        material: &SessionMaterial,
        config: &AppConfig,
        active_wake: bool,
    ) -> Result<fenxiang_core::protocol::ble_adv::BleAdvertisementConfig, ServiceEngineError> {
        let device_name =
            AppConfig::sanitize_device_name(&config.device_name, MAX_DEVICE_NAME_UTF8_BYTES);
        Ok(ble_adv::build_config(
            &material.summary6,
            &device_name,
            &material.identity.public_spki(),
            active_wake,
        )?)
    }

    /// Validates and resolves the files for one send batch.
    pub fn prepare_files(file_paths: &[String]) -> Result<PreparedFiles, ServiceEngineError> {
        if file_paths.is_empty() {
            return Err(ServiceEngineError::Argument(
                "At least one file is required (Parameter 'filePaths')".to_string(),
            ));
        }
        if file_paths.len() > dtcp::MAX_FILES {
            return Err(ServiceEngineError::Argument(
                "At most 500 files are supported (Parameter 'filePaths')".to_string(),
            ));
        }

        let mut files = Vec::with_capacity(file_paths.len());
        let mut paths = Vec::with_capacity(file_paths.len());
        let mut total_bytes: i64 = 0;

        for (index, raw) in file_paths.iter().enumerate() {
            if raw.trim().is_empty() {
                return Err(ServiceEngineError::Argument(
                    "A file path is empty (Parameter 'filePaths')".to_string(),
                ));
            }
            let full_path = std::path::absolute(raw).map_err(|err| {
                ServiceEngineError::Argument(err.to_string())
            })?;
            let metadata = std::fs::metadata(&full_path).map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    ServiceEngineError::FileNotFound(full_path.to_string_lossy().into_owned())
                } else {
                    ServiceEngineError::from(err)
                }
            })?;
            if metadata.is_dir() {
                return Err(ServiceEngineError::Argument(
                    "Directory entries are not supported (Parameter 'filePaths')".to_string(),
                ));
            }
            let length = metadata.len() as i64;
            if !(0..=dtcp::MAX_DFILE_FILE_SIZE).contains(&length) {
                return Err(ServiceEngineError::Argument(
                    "File size is outside the DFile range (Parameter 'filePaths')".to_string(),
                ));
            }

            // Readability probe; the sender re-opens the file itself.
            std::fs::File::open(&full_path).map_err(|err| match err.kind() {
                std::io::ErrorKind::NotFound => {
                    ServiceEngineError::FileNotFound(full_path.to_string_lossy().into_owned())
                }
                std::io::ErrorKind::PermissionDenied => {
                    ServiceEngineError::Unauthorized(full_path.to_string_lossy().into_owned())
                }
                _ => ServiceEngineError::from(err),
            })?;

            let name = full_path
                .file_name()
                .map(|value| value.to_string_lossy().into_owned())
                .unwrap_or_default();
            let name_bytes = name.as_bytes().to_vec();
            if name_bytes.is_empty() || name_bytes.len() > dfile::MAX_NAME_BYTES {
                return Err(ServiceEngineError::Argument(
                    "File name is invalid for DFile (Parameter 'filePaths')".to_string(),
                ));
            }

            total_bytes += length;
            if total_bytes > dtcp::MAX_DFILE_FILE_SIZE {
                return Err(ServiceEngineError::Argument(
                    "Batch size is outside the DFile range (Parameter 'filePaths')".to_string(),
                ));
            }

            files.push(PreviewFile {
                file_id: (index + 1) as i32,
                name: name_bytes,
                source_path: format!("/ShareLab/{}", name).into_bytes(),
                size: length,
            });
            paths.push(full_path.to_string_lossy().into_owned());
        }

        Ok(PreparedFiles {
            preview_files: files,
            resolved_paths: paths,
            total_bytes,
        })
    }
}

fn emit(on_status: Option<&(dyn Fn(&str) + Send + Sync)>, message: &str) {
    if let Some(handler) = on_status {
        handler(message);
    }
}

fn random_bytes(length: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut buffer);
    buffer
}

fn looks_like_gc_reply(packet: &[u8]) -> bool {
    decode_control_frame(packet)
        .map(|frame| frame.header == 4)
        .unwrap_or(false)
}

async fn connect_bound_tcp(
    local_ipv4: Ipv4Addr,
    peer: IpAddr,
    port: u16,
) -> Result<TcpStream, ServiceEngineError> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::new(IpAddr::V4(local_ipv4), 0))?;
    let connect = socket.connect(SocketAddr::new(peer, port));
    match tokio::time::timeout(DTCP_600_FIXED_PORT_TIMEOUT, connect).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) => Err(ServiceEngineError::Network(err.to_string())),
        Err(_) => Err(ServiceEngineError::Timeout(
            "The DTCP business socket connect timed out".to_string(),
        )),
    }
}

fn is_direct_mode_two_result(packet: &[u8]) -> Result<bool, ServiceEngineError> {
    let frame = decode_control_frame(packet)?;
    Ok(frame.header == 4 && frame.metadata.kind == 2)
}

async fn open_business_port_async(
    channel: &mut TcpControlChannel<'_>,
    auth3: &AuthKeyBundle,
    context32: Option<&[u8]>,
    tag: &[u8],
    ct: &CancellationToken,
) -> Result<i32, ServiceEngineError> {
    let mut exchange = SocketRequestExchange::with_options(
        auth3.clone(),
        EA1_CANDIDATE_UNVERIFIED,
        None,
        context32.map(|value| value.to_vec()),
    )?;
    let request = exchange.build_request(tag, "plaintext")?;
    channel.write_async(&request, ct).await?;
    let first = channel.read_async(ct).await?;
    let ready = if is_direct_mode_two_result(&first)? {
        exchange.consume_ready(&first)?
    } else {
        let _ = exchange.consume_ack(&first)?;
        let second = channel.read_async(ct).await?;
        exchange.consume_ready(&second)?
    };

    if !(1..=65535).contains(&ready.port) {
        return Err(ServiceEngineError::Dtcp(
            fenxiang_core::protocol::dtcp::DtcpError::protocol(
                "The published business port is invalid",
            ),
        ));
    }
    Ok(ready.port)
}

/// Classifies an engine failure into the stable, privacy-safe error code.
pub fn classify_error(err: &ServiceEngineError) -> String {
    match err {
        ServiceEngineError::FileNotFound(_) => "file_not_found".to_string(),
        ServiceEngineError::Unauthorized(_) => "file_unreadable".to_string(),
        ServiceEngineError::Radio(radio) => {
            format!("radio_{}", radio.reason().as_str().to_lowercase())
        }
        ServiceEngineError::Dfile(dfile_err) => match dfile_err {
            dfile::DfileError::Timeout(_) => "dfile_timeout".to_string(),
            dfile::DfileError::Protocol(_) => "dfile_protocol".to_string(),
            dfile::DfileError::FileNotFound(_) => "file_not_found".to_string(),
            _ => "dfile_failed".to_string(),
        },
        ServiceEngineError::Dtcp(dtcp_err) => match dtcp_err {
            fenxiang_core::protocol::dtcp::DtcpError::Timeout(_) => "dtcp_timeout".to_string(),
            fenxiang_core::protocol::dtcp::DtcpError::PeerRejected(_) => {
                "peer_rejected".to_string()
            }
            _ => "dtcp_failed".to_string(),
        },
        ServiceEngineError::Network(_) => "network_failed".to_string(),
        ServiceEngineError::Protocol(protocol) => match protocol {
            ProtocolError::Unsupported(_) => "protocol_rejected".to_string(),
            ProtocolError::Ccmp(_) | ProtocolError::Incomplete(_) => {
                "protocol_invalid".to_string()
            }
            ProtocolError::Crypto(_) => "crypto_failed".to_string(),
            ProtocolError::Argument(_) => "internal_error".to_string(),
        },
        ServiceEngineError::Cancelled | ServiceEngineError::Timeout(_) => "timeout".to_string(),
        _ => "internal_error".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir() -> std::path::PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "fenxiang-send-test-{}-{}",
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn prepare_files_accepts_valid_file() {
        let dir = temp_dir();
        let file = dir.join("a.txt");
        std::fs::write(&file, b"hello").unwrap();
        let paths = vec![file.to_string_lossy().into_owned()];
        let prepared = ShareSendEngine::prepare_files(&paths).unwrap();
        assert_eq!(prepared.preview_files.len(), 1);
        assert_eq!(prepared.total_bytes, 5);
        assert_eq!(prepared.preview_files[0].file_id, 1);
        assert_eq!(prepared.preview_files[0].name, b"a.txt".to_vec());
        assert_eq!(
            prepared.preview_files[0].source_path,
            b"/ShareLab/a.txt".to_vec()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn prepare_files_rejects_empty_blank_and_missing() {
        assert!(matches!(
            ShareSendEngine::prepare_files(&[]),
            Err(ServiceEngineError::Argument(_))
        ));
        assert!(matches!(
            ShareSendEngine::prepare_files(&["   ".to_string()]),
            Err(ServiceEngineError::Argument(_))
        ));
        let missing = std::env::temp_dir().join("fenxiang-send-missing-file.exe");
        let missing = missing.to_string_lossy().into_owned();
        assert!(matches!(
            ShareSendEngine::prepare_files(&[missing]),
            Err(ServiceEngineError::FileNotFound(_))
        ));
    }

    #[test]
    fn prepare_files_rejects_directories_and_too_many_files() {
        let dir = temp_dir();
        let path = dir.to_string_lossy().into_owned();
        assert!(matches!(
            ShareSendEngine::prepare_files(&[path]),
            Err(ServiceEngineError::Argument(_))
        ));
        let too_many = vec![String::new(); dtcp::MAX_FILES + 1];
        assert!(matches!(
            ShareSendEngine::prepare_files(&too_many),
            Err(ServiceEngineError::Argument(_))
        ));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn classify_error_matches_csharp_codes() {
        assert_eq!(
            classify_error(&ServiceEngineError::FileNotFound("x".into())),
            "file_not_found"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Unauthorized("x".into())),
            "file_unreadable"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Radio(
                fenxiang_radio::RadioError::new(
                    fenxiang_radio::RadioFailureReason::BluetoothUnavailable,
                    "x"
                )
            )),
            "radio_bluetoothunavailable"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Dfile(dfile::DfileError::timeout("x"))),
            "dfile_timeout"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Dfile(dfile::DfileError::protocol("x"))),
            "dfile_protocol"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Dtcp(
                fenxiang_core::protocol::dtcp::DtcpError::timeout("x")
            )),
            "dtcp_timeout"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Dtcp(
                fenxiang_core::protocol::dtcp::DtcpError::peer_rejected("x")
            )),
            "peer_rejected"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Network("x".into())),
            "network_failed"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Protocol(ProtocolError::unsupported("x"))),
            "protocol_rejected"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Protocol(ProtocolError::ccmp("x"))),
            "protocol_invalid"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Timeout("x".into())),
            "timeout"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Cancelled),
            "timeout"
        );
        assert_eq!(
            classify_error(&ServiceEngineError::Internal("x".into())),
            "internal_error"
        );
    }

    #[tokio::test]
    async fn send_files_async_returns_validation_failure_for_missing_file() {
        let engine = ShareSendEngine::new(None);
        let config = AppConfig::default();
        let missing = std::env::temp_dir()
            .join("fenxiang-send-validation-missing.bin")
            .to_string_lossy()
            .into_owned();
        let ct = CancellationToken::new();
        let result = engine
            .send_files_async(&config, &[missing], None, None, &ct)
            .await
            .unwrap();
        assert!(!result.ok);
        assert_eq!(result.stage, "validate");
        assert_eq!(result.error_code.as_deref(), Some("file_invalid"));
        assert_eq!(result.file_count, 0);
        assert_eq!(result.total_bytes, 0);
    }
}
