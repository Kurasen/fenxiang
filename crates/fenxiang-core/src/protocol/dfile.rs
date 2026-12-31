//! Port of Fenxiang.Core.Protocol.DfileProtocol.cs.
//!
//! DFile setting/frame codec and the UDP sender/receiver. Sockets, file
//! handles and temporary `.part` files are released through RAII / Drop.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;

use crate::protocol::hex_lower;

// ---------------------------------------------------------------------------
// Constants (copied from DfileProtocol.cs)
// ---------------------------------------------------------------------------

pub const FRAME_HEADER_SIZE: usize = 8;
pub const FILE_INFO_SIZE: usize = 12;
pub const FILE_DATA_HEADER_SIZE: usize = 6;

pub const KIND_HEADER: u8 = 1;
pub const KIND_HEADER_ACK: u8 = 2;
pub const KIND_DATA: u8 = 4;
pub const KIND_DATA_ACK: u8 = 5;
pub const KIND_DONE: u8 = 6;
pub const KIND_FINISH: u8 = 7;
pub const KIND_SETTING: u8 = 8;
pub const KIND_RST: u8 = 9;
pub const KIND_FLOW_CONTROL: u8 = 10;
pub const KIND_CONTROL: u8 = 11;
pub const KIND_PEER_DOWN: u8 = 12;
pub const KIND_BACK_PRESSURE: u8 = 13;

pub const SETTING_FRAME_SIZE: usize = 108;
pub const MAX_EXTENDED_SETTING_FRAME_SIZE: usize = 256;
pub const CONN_TYPE_UDP: i32 = 1;
pub const CONN_TYPE_TCP: i32 = 0;
pub const SETTING_DECLARED: usize = 100;
pub const SETTING_VERSION: u32 = 1;

pub const MIN_MTU: i32 = 64;
pub const MAX_MTU: i32 = 14720;
pub const MAX_FILE_COUNT: usize = 500;
pub const MAX_FILE_SIZE: i64 = 0x7FFFFFFFFF;
pub const MAX_NAME_BYTES: usize = 256;
pub const SESSION_ID: u32 = 0;
const MAX_DATAGRAM: usize = 65535;

// ---------------------------------------------------------------------------
// Errors (mirroring the C# DFile exception hierarchy)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DfileError {
    Dfile(String),
    Protocol(String),
    Setting(String),
    State(String),
    Timeout(String),
    Transport(String),
    Security(String),
    Argument(String),
    OutOfRange(String),
    FileNotFound(String),
    Io(String),
}

impl DfileError {
    pub fn dfile(message: impl Into<String>) -> Self {
        DfileError::Dfile(message.into())
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        DfileError::Protocol(message.into())
    }

    pub fn setting(message: impl Into<String>) -> Self {
        DfileError::Setting(message.into())
    }

    pub fn state(message: impl Into<String>) -> Self {
        DfileError::State(message.into())
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        DfileError::Timeout(message.into())
    }

    pub fn transport(message: impl Into<String>) -> Self {
        DfileError::Transport(message.into())
    }

    pub fn security(message: impl Into<String>) -> Self {
        DfileError::Security(message.into())
    }

    pub fn argument(message: impl AsRef<str>, param_name: &str) -> Self {
        DfileError::Argument(format!("{} (Parameter '{}')", message.as_ref(), param_name))
    }

    pub fn out_of_range(param_name: &str, message: impl AsRef<str>) -> Self {
        DfileError::OutOfRange(format!("{} (Parameter '{}')", message.as_ref(), param_name))
    }

    pub fn file_not_found(message: impl Into<String>) -> Self {
        DfileError::FileNotFound(message.into())
    }

    pub fn io(error: std::io::Error) -> Self {
        DfileError::Io(error.to_string())
    }

    pub fn message(&self) -> &str {
        match self {
            DfileError::Dfile(m)
            | DfileError::Protocol(m)
            | DfileError::Setting(m)
            | DfileError::State(m)
            | DfileError::Timeout(m)
            | DfileError::Transport(m)
            | DfileError::Security(m)
            | DfileError::Argument(m)
            | DfileError::OutOfRange(m)
            | DfileError::FileNotFound(m)
            | DfileError::Io(m) => m,
        }
    }

    /// Equivalent of `ex.GetType().Name` in C#.
    pub fn type_name(&self) -> &'static str {
        match self {
            DfileError::Dfile(_) => "DfileException",
            DfileError::Protocol(_) => "DfileProtocolException",
            DfileError::Setting(_) => "DfileSettingException",
            DfileError::State(_) => "DfileStateException",
            DfileError::Timeout(_) => "DfileTimeoutException",
            DfileError::Transport(_) => "DfileTransportException",
            DfileError::Security(_) => "DfileSecurityException",
            DfileError::Argument(_) => "ArgumentException",
            DfileError::OutOfRange(_) => "ArgumentOutOfRangeException",
            DfileError::FileNotFound(_) => "FileNotFoundException",
            DfileError::Io(_) => "IOException",
        }
    }
}

impl fmt::Display for DfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for DfileError {}

pub type DfileResult<T> = Result<T, DfileError>;

/// Maps a DFile setting `conn_type` to an explicit transport name.
pub fn transport_name_for_conn_type(conn_type: i32) -> DfileResult<&'static str> {
    match conn_type {
        CONN_TYPE_UDP => Ok("udp"),
        CONN_TYPE_TCP => Ok("tcp"),
        _ => Err(DfileError::setting(format!(
            "Unsupported DFile conn_type {}; refusing a silent transport fallback",
            conn_type
        ))),
    }
}

// ---------------------------------------------------------------------------
// Result/model structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfileSettingReply {
    pub mtu: i32,
    pub conn_type: i32,
    pub transport: String,
    pub version: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfileFrame {
    pub kind: u8,
    pub flag: u8,
    pub session_id: u32,
    pub trans_id: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfileSendFile {
    pub file_id: i32,
    pub name: String,
    pub size: i64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfileSendResult {
    pub trans_id: u16,
    pub mtu: i32,
    pub files: Vec<DfileSendFile>,
    pub protocol_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfileReceivedFile {
    pub final_path: String,
    pub file_name: String,
    pub size: i64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DfileReceiveResult {
    pub trans_id: u16,
    pub files: Vec<DfileReceivedFile>,
    pub protocol_complete: bool,
}

// ---------------------------------------------------------------------------
// Stateless setting/frame codec
// ---------------------------------------------------------------------------

pub fn build_setting_request(mtu: i32, conn_type: i32) -> DfileResult<Vec<u8>> {
    build_setting(mtu, conn_type)
}

pub fn build_setting_reply(mtu: i32, conn_type: i32) -> DfileResult<Vec<u8>> {
    build_setting(mtu, conn_type)
}

fn build_setting(mtu: i32, conn_type: i32) -> DfileResult<Vec<u8>> {
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(DfileError::setting(format!(
            "DFile setting MTU must be in {}..{}",
            MIN_MTU, MAX_MTU
        )));
    }
    let _ = transport_name_for_conn_type(conn_type)?;

    let mut frame = vec![0u8; SETTING_FRAME_SIZE];
    frame[0] = KIND_SETTING;
    frame[6..8].copy_from_slice(&(SETTING_DECLARED as u16).to_be_bytes());
    frame[8..10].copy_from_slice(&(mtu as u16).to_be_bytes());
    frame[10..12].copy_from_slice(&(conn_type as u16).to_be_bytes());
    frame[12..16].copy_from_slice(&SETTING_VERSION.to_be_bytes());
    frame[28..32].copy_from_slice(&4u32.to_be_bytes());
    Ok(frame)
}

pub fn parse_setting_reply(
    reply: &[u8],
    allow_extended_setting: bool,
) -> DfileResult<DfileSettingReply> {
    if allow_extended_setting {
        const MIN_SETTING_FRAME_SIZE: usize = 16;
        if reply.len() < MIN_SETTING_FRAME_SIZE
            || reply.len() > MAX_EXTENDED_SETTING_FRAME_SIZE
        {
            return Err(DfileError::setting(format!(
                "DFile setting reply length {} is outside the extended {}-{}-byte envelope",
                reply.len(),
                MIN_SETTING_FRAME_SIZE,
                MAX_EXTENDED_SETTING_FRAME_SIZE
            )));
        }
    } else if reply.len() != SETTING_FRAME_SIZE {
        return Err(DfileError::setting(format!(
            "DFile setting reply must be the mirrored {}-byte frame",
            SETTING_FRAME_SIZE
        )));
    }

    if reply[0] != 0x08
        || reply[1] != 0
        || reply[2] != 0
        || reply[3] != 0
        || reply[4] != 0
        || reply[5] != 0
    {
        return Err(DfileError::setting(
            "DFile setting reply header is not the mirrored 08 00 header",
        ));
    }

    let declared = u16::from_be_bytes([reply[6], reply[7]]) as usize;
    if allow_extended_setting {
        if declared != reply.len() - FRAME_HEADER_SIZE {
            return Err(DfileError::setting(
                "DFile setting reply declared length does not match the extended frame",
            ));
        }
    } else if declared != SETTING_DECLARED || declared != reply.len() - FRAME_HEADER_SIZE {
        return Err(DfileError::setting(
            "DFile setting reply declared length is not the mirrored 100",
        ));
    }

    let mtu = u16::from_be_bytes([reply[8], reply[9]]) as i32;
    let conn_type = u16::from_be_bytes([reply[10], reply[11]]) as i32;
    let version = u32::from_be_bytes([reply[12], reply[13], reply[14], reply[15]]);

    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(DfileError::setting(format!(
            "DFile setting MTU {} is outside {}..{}",
            mtu, MIN_MTU, MAX_MTU
        )));
    }
    if !(1..=4).contains(&version) {
        return Err(DfileError::setting(format!(
            "Unsupported DFile setting version: {}",
            version
        )));
    }

    let transport = transport_name_for_conn_type(conn_type)?;
    Ok(DfileSettingReply {
        mtu,
        conn_type,
        transport: transport.to_string(),
        version: version as i32,
    })
}

/// Encodes one complete DFile frame: 8-byte header + payload, big-endian.
pub fn encode_frame(
    kind: u8,
    flag: u8,
    session_id: u32,
    trans_id: u16,
    payload: &[u8],
) -> DfileResult<Vec<u8>> {
    if session_id > u16::MAX as u32 {
        return Err(DfileError::out_of_range(
            "sessionId",
            "DFile session ID must fit 16 bits",
        ));
    }
    if payload.len() > u16::MAX as usize {
        return Err(DfileError::out_of_range(
            "payload",
            "DFile payload length must fit 16 bits",
        ));
    }

    let mut frame = vec![0u8; FRAME_HEADER_SIZE + payload.len()];
    frame[0] = kind;
    frame[1] = flag;
    frame[2..4].copy_from_slice(&(session_id as u16).to_be_bytes());
    frame[4..6].copy_from_slice(&trans_id.to_be_bytes());
    frame[6..8].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    frame[FRAME_HEADER_SIZE..].copy_from_slice(payload);
    Ok(frame)
}

/// Decodes one complete DFile datagram.
pub fn decode_frame(
    datagram: &[u8],
    expected_trans_id: Option<u16>,
    expected_session_id: u32,
) -> DfileResult<DfileFrame> {
    if datagram.len() < FRAME_HEADER_SIZE {
        return Err(DfileError::protocol("DFile frame is truncated"));
    }

    let kind = datagram[0];
    let flag = datagram[1];
    let session_id = u16::from_be_bytes([datagram[2], datagram[3]]) as u32;
    let trans_id = u16::from_be_bytes([datagram[4], datagram[5]]);
    let length = u16::from_be_bytes([datagram[6], datagram[7]]) as usize;

    if datagram.len() != FRAME_HEADER_SIZE + length {
        return Err(DfileError::protocol(
            "DFile frame length field disagrees with its datagram",
        ));
    }
    if session_id != expected_session_id {
        return Err(DfileError::protocol(
            "DFile peer returned a different session",
        ));
    }
    if let Some(expected) = expected_trans_id {
        if trans_id != expected {
            return Err(DfileError::protocol(
                "DFile peer returned a different transaction",
            ));
        }
    }

    Ok(DfileFrame {
        kind,
        flag,
        session_id,
        trans_id,
        payload: datagram[FRAME_HEADER_SIZE..].to_vec(),
    })
}

fn encode_header_page(
    node_count: usize,
    records: &[u8],
    trans_id: u16,
) -> DfileResult<Vec<u8>> {
    let mut payload = vec![0u8; 2 + records.len()];
    payload[0..2].copy_from_slice(&(node_count as u16).to_be_bytes());
    payload[2..].copy_from_slice(records);
    encode_frame(KIND_HEADER, 0, SESSION_ID, trans_id, &payload)
}

pub(crate) fn build_header_pages(
    files: &[(i32, i64, Vec<u8>)],
    trans_id: u16,
    mtu: i32,
) -> DfileResult<Vec<Vec<u8>>> {
    let payload_capacity = mtu - FRAME_HEADER_SIZE as i32;
    let page_capacity = payload_capacity - 2;
    if page_capacity <= 0 {
        return Err(DfileError::protocol(
            "DFile MTU is too small for a header page",
        ));
    }
    let page_capacity = page_capacity as usize;

    let mut pages = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for (file_id, size, name_bytes) in files {
        let mut record = vec![0u8; FILE_INFO_SIZE + name_bytes.len()];
        record[0..2].copy_from_slice(&(*file_id as u16).to_be_bytes());
        record[2..10].copy_from_slice(&(*size as u64).to_be_bytes());
        record[10..12].copy_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        record[FILE_INFO_SIZE..].copy_from_slice(name_bytes);

        if record.len() > page_capacity {
            return Err(DfileError::protocol(format!(
                "File name cannot fit in the negotiated DFile MTU: {}",
                file_id
            )));
        }

        if !current.is_empty() && current.len() + record.len() > page_capacity {
            pages.push(encode_header_page(files.len(), &current, trans_id)?);
            current = Vec::new();
        }
        current.extend_from_slice(&record);
    }

    if !current.is_empty() {
        pages.push(encode_header_page(files.len(), &current, trans_id)?);
    }

    Ok(pages)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn full_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn random_guid_hex() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex_lower(&bytes)
}

fn parse_id_list(frame: &DfileFrame) -> DfileResult<Vec<i32>> {
    if frame.payload.is_empty() || frame.payload.len() % 2 != 0 {
        return Err(DfileError::protocol(
            "DFile file-ID list has invalid dimensions",
        ));
    }
    let mut ids = Vec::with_capacity(frame.payload.len() / 2);
    let mut offset = 0;
    while offset < frame.payload.len() {
        ids.push(u16::from_be_bytes([frame.payload[offset], frame.payload[offset + 1]]) as i32);
        offset += 2;
    }
    Ok(ids)
}

fn build_id_list(ids: &[i32]) -> Vec<u8> {
    let mut payload = vec![0u8; ids.len() * 2];
    for (index, id) in ids.iter().enumerate() {
        let at = index * 2;
        payload[at..at + 2].copy_from_slice(&(*id as u16).to_be_bytes());
    }
    payload
}

#[derive(Clone)]
struct PreparedFile {
    file_id: i32,
    path: PathBuf,
    name: String,
    size: i64,
    name_bytes: Vec<u8>,
    modified: SystemTime,
}

fn is_valid_send_name(name: &str, name_bytes: &[u8]) -> bool {
    if name_bytes.is_empty() || name_bytes.len() > MAX_NAME_BYTES {
        return false;
    }
    if name == "." || name == ".." {
        return false;
    }
    let last = name.chars().last().unwrap_or('\0');
    if last == ' ' || last == '.' {
        return false;
    }
    for c in name.chars() {
        if (c as u32) < 32 || matches!(c, '/' | '\\' | ':' | '\0') {
            return false;
        }
    }
    true
}

fn prepare_files(paths: &[String]) -> DfileResult<Vec<PreparedFile>> {
    if paths.is_empty() {
        return Err(DfileError::argument(
            "At least one file is required",
            "paths",
        ));
    }
    if paths.len() > MAX_FILE_COUNT {
        return Err(DfileError::argument(
            format!(
                "DFile supports at most {} files per batch",
                MAX_FILE_COUNT
            ),
            "paths",
        ));
    }

    let mut prepared = Vec::with_capacity(paths.len());
    for (index, raw) in paths.iter().enumerate() {
        let metadata = std::fs::metadata(raw)
            .map_err(|_| DfileError::file_not_found("DFile source file not found"))?;
        if metadata.is_dir() {
            return Err(DfileError::argument(
                format!("Not a regular file: {}", raw),
                "paths",
            ));
        }
        let size = metadata.len() as i64;
        if size > MAX_FILE_SIZE {
            return Err(DfileError::argument(
                format!("File exceeds the native DFile size range: {}", raw),
                "paths",
            ));
        }

        let name = Path::new(raw)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let name_bytes = name.as_bytes().to_vec();
        if !is_valid_send_name(&name, &name_bytes) {
            return Err(DfileError::argument(
                format!("File name is not valid for DFile: {}", name),
                "paths",
            ));
        }

        prepared.push(PreparedFile {
            file_id: index as i32 + 1,
            path: full_path(Path::new(raw)),
            name,
            size,
            name_bytes,
            modified: metadata.modified().unwrap_or(UNIX_EPOCH),
        });
    }
    Ok(prepared)
}

fn check_identity(file: &PreparedFile) -> DfileResult<()> {
    let valid = match std::fs::metadata(&file.path) {
        Ok(metadata) => {
            !metadata.is_dir()
                && metadata.len() as i64 == file.size
                && metadata.modified().ok() == Some(file.modified)
        }
        Err(_) => false,
    };
    if !valid {
        return Err(DfileError::protocol(format!(
            "File changed during DFile transfer: {}",
            file.path.display()
        )));
    }
    Ok(())
}

fn read_exactly(stream: &mut File, buffer: &mut [u8]) -> DfileResult<()> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        let read = stream
            .read(&mut buffer[offset..])
            .map_err(DfileError::io)?;
        if read == 0 {
            return Err(DfileError::protocol(
                "File ended before its advertised DFile size",
            ));
        }
        offset += read;
    }
    Ok(())
}

fn write_data_frame_header(
    frame: &mut [u8],
    flag: u8,
    trans_id: u16,
    file_id: i32,
    sequence: u32,
    payload_length: usize,
) {
    frame[0] = KIND_DATA;
    frame[1] = flag;
    frame[2..4].copy_from_slice(&(SESSION_ID as u16).to_be_bytes());
    frame[4..6].copy_from_slice(&trans_id.to_be_bytes());
    frame[6..8].copy_from_slice(&(payload_length as u16).to_be_bytes());

    let data_offset = FRAME_HEADER_SIZE;
    frame[data_offset..data_offset + 2].copy_from_slice(&(file_id as u16).to_be_bytes());
    frame[data_offset + 2..data_offset + 6].copy_from_slice(&sequence.to_be_bytes());
}

// ---------------------------------------------------------------------------
// UDP sender (initiator)
// ---------------------------------------------------------------------------

pub struct DfileUdpSender {
    socket: UdpSocket,
    on_trace: Option<Box<dyn Fn(&str) + Send + Sync>>,
    early_done_datagram: Option<Vec<u8>>,
    timeout: Option<Duration>,
}

impl DfileUdpSender {
    pub fn new(
        socket: UdpSocket,
        peer_ip: &str,
        timeout_ms: i32,
        on_trace: Option<Box<dyn Fn(&str) + Send + Sync>>,
    ) -> DfileResult<Self> {
        let address: Ipv4Addr = peer_ip.parse().map_err(|_| {
            DfileError::argument(
                "An explicit IPv4 DFile peer address is required",
                "peerIp",
            )
        })?;

        let octets = address.octets();
        let multicast = (224..=239).contains(&octets[0]);
        let broadcast = octets == [255, 255, 255, 255];
        if address == Ipv4Addr::UNSPECIFIED || multicast || broadcast {
            return Err(DfileError::argument(
                "DFile peer must be an explicit unicast IPv4 address",
                "peerIp",
            ));
        }

        let remote = socket.peer_addr().ok();
        let connected = match remote {
            Some(remote) => match remote.ip() {
                std::net::IpAddr::V4(v4) => v4 == address,
                std::net::IpAddr::V6(_) => false,
            },
            None => false,
        };
        if !connected {
            return Err(DfileError::argument(
                "The UDP socket must already be connected to the selected DFile peer",
                "socket",
            ));
        }

        Ok(Self {
            socket,
            on_trace,
            early_done_datagram: None,
            timeout: if timeout_ms > 0 {
                Some(Duration::from_millis(timeout_ms as u64))
            } else {
                None
            },
        })
    }

    async fn receive_datagram(&self) -> DfileResult<Vec<u8>> {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let result = match self.timeout {
            Some(timeout) => match tokio::time::timeout(timeout, self.socket.recv(&mut buffer)).await {
                Ok(result) => result,
                Err(_) => return Err(DfileError::timeout("DFile UDP receive timed out")),
            },
            None => self.socket.recv(&mut buffer).await,
        };
        let length = match result {
            Ok(length) => length,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(DfileError::timeout("DFile UDP receive timed out"))
            }
            Err(error) => {
                return Err(DfileError::transport(format!(
                    "DFile UDP receive failed: {}",
                    error
                )))
            }
        };
        if length == 0 {
            return Err(DfileError::protocol("DFile UDP datagram is empty"));
        }
        buffer.truncate(length);
        Ok(buffer)
    }

    async fn send_datagram(&self, datagram: &[u8]) -> DfileResult<()> {
        let sent = match self.socket.send(datagram).await {
            Ok(sent) => sent,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(DfileError::timeout("DFile UDP send timed out"))
            }
            Err(error) => {
                return Err(DfileError::transport(format!(
                    "DFile UDP send failed: {}",
                    error
                )))
            }
        };
        if sent != datagram.len() {
            return Err(DfileError::transport(
                "DFile UDP datagram was sent incompletely",
            ));
        }
        Ok(())
    }

    /// Sends one complete multi-file batch and returns per-file SHA-256.
    pub async fn send_files(
        &mut self,
        paths: &[String],
        trans_id: u16,
    ) -> DfileResult<DfileSendResult> {
        if trans_id == 0 {
            return Err(DfileError::argument(
                "DFile transaction ID must come from the active session",
                "transId",
            ));
        }

        let files = prepare_files(paths)?;
        self.early_done_datagram = None;

        // 1) Setting negotiation.
        self.send_datagram(&build_setting_request(1472, CONN_TYPE_UDP)?)
            .await?;
        let setting_reply = loop {
            let datagram = self.receive_datagram().await?;
            if datagram.len() < FRAME_HEADER_SIZE {
                continue;
            }
            let kind = datagram[0];
            if kind == KIND_RST {
                return Err(DfileError::protocol("DFile peer sent RST"));
            }
            if kind != KIND_SETTING {
                continue;
            }
            break datagram;
        };

        let setting = parse_setting_reply(&setting_reply, true)?;
        if setting.conn_type != CONN_TYPE_UDP {
            return Err(DfileError::setting(format!(
                "DfileUdpSender requires conn_type={}, peer selected {}",
                CONN_TYPE_UDP, setting.conn_type
            )));
        }
        let mtu = setting.mtu;

        // 2) Header pages, then wait for the full per-file confirmation set.
        let header_input: Vec<(i32, i64, Vec<u8>)> = files
            .iter()
            .map(|f| (f.file_id, f.size, f.name_bytes.clone()))
            .collect();
        let pages = build_header_pages(&header_input, trans_id, mtu)?;
        for page in &pages {
            self.send_datagram(page).await?;
        }

        let expected_ids: HashSet<i32> = files.iter().map(|f| f.file_id).collect();
        let mut confirmed_ids: HashSet<i32> = HashSet::new();
        while confirmed_ids != expected_ids {
            let frame = self.receive_frame(trans_id, KIND_HEADER_ACK, None, 0).await?;
            let received = parse_id_list(&frame)?;
            if received.is_empty() || !received.iter().all(|id| expected_ids.contains(id)) {
                return Err(DfileError::protocol(
                    "DFile header confirmation contains an unknown file ID",
                ));
            }
            confirmed_ids.extend(received);
        }

        // 3) Stream type-4 data blocks with a running SHA-256 per file.
        let block_size = mtu - FRAME_HEADER_SIZE as i32 - FILE_DATA_HEADER_SIZE as i32;
        if block_size <= 0 {
            return Err(DfileError::protocol(
                "DFile MTU is too small for a data block",
            ));
        }

        let files_by_id: HashMap<i32, PreparedFile> =
            files.iter().map(|f| (f.file_id, f.clone())).collect();
        let mut digest_by_id: HashMap<i32, String> = HashMap::new();

        let mut rate_bytes_per_sec: f64 = 16.0 * 1024.0 * 1024.0;
        const MIN_RATE_BYTES_PER_SEC: f64 = 1.5 * 1024.0 * 1024.0;
        const MAX_RATE_BYTES_PER_SEC: f64 = 65.0 * 1024.0 * 1024.0;
        let mut last_backoff_tick: u64 = 0;
        const PACE_CHECK_BLOCKS: usize = 32;
        let pace_watch = Instant::now();
        let mut last_refill_sec = 0.0f64;
        let mut token_bytes: f64 = 256.0 * 1024.0;
        let mut clean_watch = Instant::now();
        let mut sent_blocks: usize = 0;
        let mut total_sent_bytes: i64 = 0;
        let mut ack_count: i64 = 0;
        let mut retry_blocks: i64 = 0;
        let mut other_kinds: i64 = 0;
        let mut trace_watch = Instant::now();

        const DATA_OFFSET: usize = FRAME_HEADER_SIZE + FILE_DATA_HEADER_SIZE;
        let mut frame_buffer = vec![0u8; DATA_OFFSET + block_size as usize];

        for file in &files {
            check_identity(file)?;
            let mut hasher = Sha256::new();
            {
                let mut source = File::open(&file.path).map_err(DfileError::io)?;
                let mut remaining = file.size;
                let mut sequence: u32 = 0;
                while remaining > 0 {
                    let take = std::cmp::min(block_size as i64, remaining) as usize;
                    read_exactly(&mut source, &mut frame_buffer[DATA_OFFSET..DATA_OFFSET + take])?;
                    let last = take as i64 == remaining;
                    let flag = if last {
                        3u8
                    } else if sequence == 0 {
                        0u8
                    } else {
                        1u8
                    };

                    write_data_frame_header(
                        &mut frame_buffer,
                        flag,
                        trans_id,
                        file.file_id,
                        sequence,
                        FILE_DATA_HEADER_SIZE + take,
                    );
                    self.send_datagram(&frame_buffer[..DATA_OFFSET + take])
                        .await?;
                    hasher.update(&frame_buffer[DATA_OFFSET..DATA_OFFSET + take]);
                    token_bytes -= take as f64;
                    total_sent_bytes += take as i64;
                    remaining -= take as i64;
                    sequence += 1;
                    sent_blocks += 1;

                    if sent_blocks % PACE_CHECK_BLOCKS == 0 {
                        self.drain_available_acks(
                            trans_id,
                            &files_by_id,
                            block_size,
                            &mut rate_bytes_per_sec,
                            MIN_RATE_BYTES_PER_SEC,
                            &mut clean_watch,
                            &mut last_backoff_tick,
                            &mut ack_count,
                            &mut retry_blocks,
                            &mut other_kinds,
                        )
                        .await?;

                        if clean_watch.elapsed().as_secs_f64() >= 0.5
                            && rate_bytes_per_sec < MAX_RATE_BYTES_PER_SEC
                        {
                            rate_bytes_per_sec = (rate_bytes_per_sec
                                + (3.0 * 1024.0 * 1024.0))
                                .min(MAX_RATE_BYTES_PER_SEC);
                            clean_watch = Instant::now();
                        }

                        let now_sec = pace_watch.elapsed().as_secs_f64();
                        let delta_sec = now_sec - last_refill_sec;
                        last_refill_sec = now_sec;
                        let max_burst =
                            (256.0 * 1024.0f64).max(rate_bytes_per_sec * 0.05);
                        token_bytes = max_burst
                            .min(token_bytes + (delta_sec * rate_bytes_per_sec));
                        // Rust f64 has no total_cmp requirement here; normal < works.
                        let token_now: f64 = token_bytes;
                        if token_now < 0.0 {
                            let wait_ms = (-token_now) * 1000.0 / rate_bytes_per_sec;
                            if wait_ms >= 2.0 {
                                let sleep_ms = (wait_ms - 1.0).min(100.0) as u64;
                                if sleep_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                                }
                                let after_sec = pace_watch.elapsed().as_secs_f64();
                                token_bytes = max_burst.min(
                                    token_bytes
                                        + ((after_sec - last_refill_sec) * rate_bytes_per_sec),
                                );
                                last_refill_sec = after_sec;
                            }
                        }

                        if trace_watch.elapsed().as_secs_f64() >= 10.0 {
                            if let Some(on_trace) = &self.on_trace {
                                on_trace(&format!(
                                    "tx_dfile_stat:mb={},rate_mb={:.1},acks={},retries={},other={}",
                                    total_sent_bytes / (1024 * 1024),
                                    rate_bytes_per_sec / (1024.0 * 1024.0),
                                    ack_count,
                                    retry_blocks,
                                    other_kinds
                                ));
                            }
                            trace_watch = Instant::now();
                        }
                    }
                }
            }

            check_identity(file)?;
            let hash = hasher.finalize();
            digest_by_id.insert(file.file_id, hex_lower(&hash));
        }

        // 4) Wait for the full type-6 completion list.
        self.drain_available_acks(
            trans_id,
            &files_by_id,
            block_size,
            &mut rate_bytes_per_sec,
            MIN_RATE_BYTES_PER_SEC,
            &mut clean_watch,
            &mut last_backoff_tick,
            &mut ack_count,
            &mut retry_blocks,
            &mut other_kinds,
        )
        .await?;

        loop {
            let frame = if let Some(early) = self.early_done_datagram.take() {
                decode_frame(&early, Some(trans_id), SESSION_ID)?
            } else {
                self.receive_frame(trans_id, KIND_DONE, Some(&files_by_id), block_size)
                    .await?
            };

            let done_ids = parse_id_list(&frame)?;
            let done_set: HashSet<i32> = done_ids.into_iter().collect();
            if done_set != expected_ids {
                return Err(DfileError::protocol(
                    "Phone did not confirm every file in the DFile batch",
                ));
            }
            break;
        }

        // 5) Finish.
        self.send_datagram(&encode_frame(
            KIND_FINISH,
            0,
            SESSION_ID,
            trans_id,
            &[],
        )?)
        .await?;

        let result_files = files
            .iter()
            .map(|f| DfileSendFile {
                file_id: f.file_id,
                name: f.name.clone(),
                size: f.size,
                sha256_hex: digest_by_id[&f.file_id].clone(),
            })
            .collect();
        Ok(DfileSendResult {
            trans_id,
            mtu,
            files: result_files,
            protocol_complete: true,
        })
    }

    async fn receive_frame(
        &mut self,
        trans_id: u16,
        expected_kind: u8,
        files_by_id: Option<&HashMap<i32, PreparedFile>>,
        block_size: i32,
    ) -> DfileResult<DfileFrame> {
        loop {
            let datagram = self.receive_datagram().await?;
            if datagram.len() < FRAME_HEADER_SIZE {
                continue;
            }
            let kind = datagram[0];
            if kind == KIND_RST {
                return Err(DfileError::protocol("DFile peer sent RST"));
            }

            if kind == KIND_DATA_ACK {
                if let Some(files_by_id) = files_by_id {
                    let retries =
                        try_parse_data_ack_retries(&datagram, trans_id, files_by_id, block_size);
                    if !retries.is_empty() {
                        self.retransmit_blocks(&retries, files_by_id, block_size, trans_id, 0.0)
                            .await?;
                    }
                    continue;
                }
            }

            if kind != expected_kind {
                continue;
            }
            return decode_frame(&datagram, Some(trans_id), SESSION_ID);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn drain_available_acks(
        &mut self,
        trans_id: u16,
        files_by_id: &HashMap<i32, PreparedFile>,
        block_size: i32,
        rate_bytes_per_sec: &mut f64,
        min_rate_bytes_per_sec: f64,
        clean_watch: &mut Instant,
        last_backoff_tick: &mut u64,
        ack_count: &mut i64,
        retry_blocks: &mut i64,
        other_kinds: &mut i64,
    ) -> DfileResult<()> {
        const MAX_DATAGRAMS_PER_DRAIN: usize = 64;
        let mut retry_order: Vec<(i32, u32)> = Vec::new();
        let mut retry_seen: HashSet<(i32, u32)> = HashSet::new();
        let mut buffer = vec![0u8; MAX_DATAGRAM];

        for _ in 0..MAX_DATAGRAMS_PER_DRAIN {
            let length = match self.socket.try_recv(&mut buffer) {
                Ok(length) => length,
                Err(_) => break,
            };
            if length == 0 {
                return Err(DfileError::protocol("DFile UDP datagram is empty"));
            }
            let datagram = &buffer[..length];
            if datagram.len() < FRAME_HEADER_SIZE {
                continue;
            }

            let kind = datagram[0];
            if kind == KIND_RST || kind == KIND_PEER_DOWN {
                return Err(DfileError::protocol(format!(
                    "DFile peer aborted (kind={})",
                    kind
                )));
            }

            if kind == KIND_FLOW_CONTROL || kind == KIND_BACK_PRESSURE {
                *other_kinds += 1;
                continue;
            }

            if kind == KIND_DATA_ACK {
                *ack_count += 1;
                for unit in try_parse_data_ack_retries(datagram, trans_id, files_by_id, block_size)
                {
                    if retry_seen.insert(unit) {
                        retry_order.push(unit);
                    }
                }
                continue;
            }

            if kind == 0 || kind == KIND_CONTROL {
                continue;
            }

            if kind == KIND_DONE && self.early_done_datagram.is_none() {
                self.early_done_datagram = Some(datagram.to_vec());
            }
            *other_kinds += 1;
        }

        if !retry_order.is_empty() {
            let now = now_ms();
            if now.saturating_sub(*last_backoff_tick) >= 250 {
                *rate_bytes_per_sec =
                    min_rate_bytes_per_sec.max(*rate_bytes_per_sec * 0.80);
                *last_backoff_tick = now;
            }
            *clean_watch = Instant::now();
        }

        if !retry_order.is_empty() {
            *retry_blocks += retry_order.len() as i64;
            let rate = *rate_bytes_per_sec;
            self.retransmit_blocks(&retry_order, files_by_id, block_size, trans_id, rate)
                .await?;
        }
        Ok(())
    }

    async fn retransmit_blocks(
        &self,
        retries: &[(i32, u32)],
        files_by_id: &HashMap<i32, PreparedFile>,
        block_size: i32,
        trans_id: u16,
        rate_bytes_per_sec: f64,
    ) -> DfileResult<()> {
        const DATA_OFFSET: usize = FRAME_HEADER_SIZE + FILE_DATA_HEADER_SIZE;
        let mut retransmit_frame = vec![0u8; DATA_OFFSET + block_size as usize];
        let mut streams: HashMap<i32, File> = HashMap::new();
        let pace_watch = Instant::now();
        let mut paced_bytes: i64 = 0;
        let mut paced_blocks: i64 = 0;

        for &(file_id, sequence) in retries {
            let file = match files_by_id.get(&file_id) {
                Some(file) => file,
                None => continue,
            };
            let offset = sequence as i64 * block_size as i64;
            let remaining = file.size - offset;
            if remaining <= 0 {
                continue;
            }

            if !streams.contains_key(&file_id) {
                let source = File::open(&file.path).map_err(DfileError::io)?;
                streams.insert(file_id, source);
            }
            let source = streams.get_mut(&file_id).unwrap();

            let take = std::cmp::min(block_size as i64, remaining) as usize;
            source
                .seek(SeekFrom::Start(offset as u64))
                .map_err(DfileError::io)?;
            read_exactly(
                source,
                &mut retransmit_frame[DATA_OFFSET..DATA_OFFSET + take],
            )?;

            let last = offset + take as i64 == file.size;
            let flag = if last {
                3u8
            } else if sequence == 0 {
                0u8
            } else {
                1u8
            };

            write_data_frame_header(
                &mut retransmit_frame,
                flag,
                trans_id,
                file_id,
                sequence,
                FILE_DATA_HEADER_SIZE + take,
            );
            self.send_datagram(&retransmit_frame[..DATA_OFFSET + take])
                .await?;

            paced_bytes += take as i64;
            paced_blocks += 1;
            if rate_bytes_per_sec > 0.0 && paced_blocks % 64 == 0 {
                let target_ms = paced_bytes as f64 * 1000.0 / rate_bytes_per_sec;
                let elapsed_ms = pace_watch.elapsed().as_secs_f64() * 1000.0;
                if target_ms > elapsed_ms + 1.0 {
                    let sleep_ms = (target_ms - elapsed_ms).min(200.0) as u64;
                    if sleep_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                    }
                }
            }
        }

        // `streams` is dropped here, closing every open read handle.
        drop(streams);
        Ok(())
    }
}

fn try_parse_data_ack_retries(
    datagram: &[u8],
    expected_trans_id: u16,
    files_by_id: &HashMap<i32, PreparedFile>,
    block_size: i32,
) -> Vec<(i32, u32)> {
    let mut listed = Vec::new();
    if datagram.len() < FRAME_HEADER_SIZE || datagram[0] != KIND_DATA_ACK {
        return listed;
    }

    let trans_id = u16::from_be_bytes([datagram[4], datagram[5]]);
    let declared = u16::from_be_bytes([datagram[6], datagram[7]]) as usize;
    if trans_id != expected_trans_id || declared != datagram.len() - FRAME_HEADER_SIZE {
        return listed;
    }
    if declared < 6 || declared % 6 != 0 {
        return listed;
    }
    if declared <= 6 {
        return listed;
    }

    // v1: 6-byte feedback header, units start at payload offset 6.
    if try_collect_data_retry_units(
        &datagram[FRAME_HEADER_SIZE + 6..],
        files_by_id,
        block_size,
        &mut listed,
    ) {
        return listed;
    }

    // v2: 12-byte feedback header, units start at payload offset 12.
    listed.clear();
    if declared >= 12
        && try_collect_data_retry_units(
            &datagram[FRAME_HEADER_SIZE + 12..],
            files_by_id,
            block_size,
            &mut listed,
        )
    {
        return listed;
    }

    listed.clear();
    listed
}

fn try_collect_data_retry_units(
    units: &[u8],
    files_by_id: &HashMap<i32, PreparedFile>,
    block_size: i32,
    listed: &mut Vec<(i32, u32)>,
) -> bool {
    if units.len() % FILE_DATA_HEADER_SIZE != 0 {
        return false;
    }

    let mut pending = Vec::new();
    let mut seen: HashSet<(i32, u32)> = HashSet::new();
    let mut offset = 0;
    while offset < units.len() {
        let file_id = u16::from_be_bytes([units[offset], units[offset + 1]]) as i32;
        let sequence = u32::from_be_bytes([
            units[offset + 2],
            units[offset + 3],
            units[offset + 4],
            units[offset + 5],
        ]);
        let file = match files_by_id.get(&file_id) {
            Some(file) if file.size > 0 => file,
            _ => return false,
        };

        let total_blocks = (file.size + block_size as i64 - 1) / block_size as i64;
        if sequence as i64 >= total_blocks {
            return false;
        }

        let unit = (file_id, sequence);
        if seen.insert(unit) {
            pending.push(unit);
        }
        offset += FILE_DATA_HEADER_SIZE;
    }

    listed.extend(pending);
    true
}

// ---------------------------------------------------------------------------
// UDP receiver (responder)
// ---------------------------------------------------------------------------

struct HeaderFile {
    file_id: i32,
    size: i64,
    name: String,
}

struct HeaderPage {
    node_count: i32,
    files: Vec<HeaderFile>,
}

fn parse_header_page(payload: &[u8]) -> DfileResult<HeaderPage> {
    if payload.len() < 2 {
        return Err(DfileError::protocol("DFile file header is truncated"));
    }

    let node_count = u16::from_be_bytes([payload[0], payload[1]]) as i32;
    if !(1..=MAX_FILE_COUNT as i32).contains(&node_count) {
        return Err(DfileError::protocol(
            "DFile file header node count is out of range",
        ));
    }

    let mut files = Vec::new();
    let mut used: HashSet<i32> = HashSet::new();
    let mut offset = 2usize;
    while offset < payload.len() {
        if payload.len() - offset < FILE_INFO_SIZE {
            return Err(DfileError::protocol("DFile file metadata is truncated"));
        }

        let file_id = u16::from_be_bytes([payload[offset], payload[offset + 1]]) as i32;
        let size = u64::from_be_bytes([
            payload[offset + 2],
            payload[offset + 3],
            payload[offset + 4],
            payload[offset + 5],
            payload[offset + 6],
            payload[offset + 7],
            payload[offset + 8],
            payload[offset + 9],
        ]) as i64;
        let name_length =
            u16::from_be_bytes([payload[offset + 10], payload[offset + 11]]) as usize;
        offset += FILE_INFO_SIZE;

        if file_id == 0
            || file_id > node_count
            || used.contains(&file_id)
            || name_length == 0
            || name_length > MAX_NAME_BYTES
            || name_length > payload.len() - offset
        {
            return Err(DfileError::protocol(
                "DFile file metadata has invalid dimensions",
            ));
        }

        if size < 0 || size > MAX_FILE_SIZE {
            return Err(DfileError::protocol("DFile file size is out of range"));
        }

        let name_bytes = &payload[offset..offset + name_length];
        let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| {
            DfileError::protocol("DFile file name is not valid UTF-8")
        })?;

        offset += name_length;
        used.insert(file_id);
        files.push(HeaderFile {
            file_id,
            size,
            name,
        });
    }

    if files.is_empty() {
        return Err(DfileError::protocol(
            "DFile file header has no file records",
        ));
    }

    Ok(HeaderPage { node_count, files })
}

struct ReceiveFileState {
    file_id: i32,
    size: i64,
    name: String,
    directory: PathBuf,
    expected_blocks: usize,
    received: Vec<bool>,
    temp_path: PathBuf,
    stream: Option<File>,
    current_position: u64,
    received_count: usize,
    highest_received: i32,
    end_seen: bool,
}

impl ReceiveFileState {
    fn new(
        file_id: i32,
        size: i64,
        name: String,
        block_size: i32,
        directory: &Path,
    ) -> Self {
        let expected_blocks = if size <= 0 {
            0
        } else {
            ((size + block_size as i64 - 1) / block_size as i64) as usize
        };
        let temp_path = directory.join(format!(".{}.part", random_guid_hex()));
        Self {
            file_id,
            size,
            name,
            directory: directory.to_path_buf(),
            expected_blocks,
            received: vec![false; expected_blocks],
            temp_path,
            stream: None,
            current_position: 0,
            received_count: 0,
            highest_received: -1,
            end_seen: expected_blocks == 0,
        }
    }

    fn complete(&self) -> bool {
        self.received_count == self.expected_blocks && self.end_seen
    }

    fn open(&mut self) -> DfileResult<()> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&self.temp_path)
            .map_err(DfileError::io)?;
        self.stream = Some(file);
        self.current_position = 0;
        Ok(())
    }

    fn close(&mut self) {
        self.stream.take();
    }
}

impl Drop for ReceiveFileState {
    fn drop(&mut self) {
        self.stream.take();
        if !self.temp_path.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

pub struct DfileUdpReceiver {
    socket: UdpSocket,
    target_directory: PathBuf,
    timeout_ms: i32,
    finish_timeout_ms: i32,
    peer: Option<SocketAddr>,
}

impl DfileUdpReceiver {
    pub fn new(
        socket: UdpSocket,
        target_directory: &str,
        timeout_ms: i32,
        finish_timeout_ms: i32,
    ) -> DfileResult<Self> {
        if socket.local_addr().is_err() {
            return Err(DfileError::argument(
                "The UDP socket must be bound before receiving",
                "socket",
            ));
        }
        if target_directory.trim().is_empty() {
            return Err(DfileError::argument(
                "A target directory is required",
                "targetDirectory",
            ));
        }

        let target_directory = full_path(Path::new(target_directory));
        std::fs::create_dir_all(&target_directory).map_err(DfileError::io)?;

        Ok(Self {
            socket,
            target_directory,
            timeout_ms,
            finish_timeout_ms: if finish_timeout_ms > 0 {
                finish_timeout_ms
            } else {
                3000
            },
            peer: None,
        })
    }

    /// Receives one complete DFile batch and persists it to the target directory.
    pub async fn receive_files(&mut self) -> DfileResult<DfileReceiveResult> {
        let mut states: HashMap<i32, ReceiveFileState> = HashMap::new();
        let result = self.receive_files_core(&mut states).await;
        // On error the states map is dropped here; ReceiveFileState::drop
        // closes streams and deletes every unfinished .part file.
        result
    }

    async fn receive_files_core(
        &mut self,
        states: &mut HashMap<i32, ReceiveFileState>,
    ) -> DfileResult<DfileReceiveResult> {
        // 1) Setting request -> 108-byte reply.
        let mtu: i32;
        let block_size: i32;
        loop {
            let (request_bytes, peer) = self.receive_from().await?;
            if request_bytes.len() < FRAME_HEADER_SIZE {
                continue;
            }
            let kind = request_bytes[0];
            if is_ignored_receive_kind(kind) {
                continue;
            }
            if kind == KIND_RST {
                return Err(DfileError::protocol("DFile peer sent RST"));
            }
            if kind != KIND_SETTING {
                continue;
            }

            let request = parse_setting_reply(&request_bytes, true)?;
            self.peer = Some(peer);
            mtu = request.mtu;
            block_size = mtu - FRAME_HEADER_SIZE as i32 - FILE_DATA_HEADER_SIZE as i32;
            if block_size <= 0 {
                return Err(DfileError::protocol(
                    "DFile MTU is too small for a data block",
                ));
            }
            self.send_to(&build_setting_reply(mtu, CONN_TYPE_UDP)?, peer)
                .await?;
            break;
        }

        // 2) Header pages -> per-page acknowledgements.
        let mut node_count: Option<i32> = None;
        let mut trans_id: u16 = 0;
        let mut trans_known = false;
        loop {
            let (datagram, peer) = self.receive_from().await?;
            self.ensure_peer(peer)?;
            if datagram.len() < FRAME_HEADER_SIZE {
                return Err(DfileError::protocol("DFile datagram is truncated"));
            }
            let kind = datagram[0];
            if is_ignored_receive_kind(kind) {
                continue;
            }
            if kind == KIND_SETTING {
                self.send_to(&build_setting_reply(mtu, CONN_TYPE_UDP)?, peer)
                    .await?;
                continue;
            }
            if kind != KIND_HEADER {
                return Err(DfileError::protocol(format!(
                    "Expected a DFile file header (gotKind={} len={})",
                    kind,
                    datagram.len()
                )));
            }

            let frame = decode_frame(
                &datagram,
                if trans_known { Some(trans_id) } else { None },
                SESSION_ID,
            )?;
            if !trans_known {
                trans_id = frame.trans_id;
                trans_known = true;
            }

            let page = parse_header_page(&frame.payload)?;
            match node_count {
                None => node_count = Some(page.node_count),
                Some(count) if count != page.node_count => {
                    return Err(DfileError::protocol(
                        "DFile file-header node count changed between pages",
                    ))
                }
                _ => {}
            }

            for record in &page.files {
                if let Some(existing) = states.get(&record.file_id) {
                    if existing.size != record.size || existing.name != record.name {
                        return Err(DfileError::protocol(
                            "DFile file metadata changed between header pages",
                        ));
                    }
                    continue;
                }
                states.insert(
                    record.file_id,
                    ReceiveFileState::new(
                        record.file_id,
                        record.size,
                        record.name.clone(),
                        block_size,
                        &self.target_directory,
                    ),
                );
            }

            let mut page_ids: Vec<i32> = page.files.iter().map(|f| f.file_id).collect();
            page_ids.sort_unstable();
            self.send_to(
                &encode_frame(
                    KIND_HEADER_ACK,
                    0,
                    SESSION_ID,
                    trans_id,
                    &build_id_list(&page_ids),
                )?,
                peer,
            )
            .await?;

            if states.len() == node_count.unwrap_or(0) as usize {
                break;
            }
        }

        // 3) Data blocks into per-file temp streams.
        for state in states.values_mut() {
            state.open()?;
        }

        let data_phase_started = now_ms();
        let mut inactivity_deadline = if self.timeout_ms > 0 {
            data_phase_started + self.timeout_ms as u64
        } else {
            u64::MAX
        };
        let mut received_any_data = false;
        let mut last_missing_ack_ms: u64 = 0;
        let mut last_gap_check_ms = data_phase_started;

        while !states.values().all(|state| state.complete()) {
            let ready = matches!(
                tokio::time::timeout(Duration::from_millis(50), self.socket.readable()).await,
                Ok(Ok(()))
            );
            if !ready {
                let now = now_ms();
                if now >= inactivity_deadline {
                    return Err(DfileError::timeout("DFile UDP receive timed out"));
                }
                if (received_any_data || now.saturating_sub(data_phase_started) > 400)
                    && now.saturating_sub(last_missing_ack_ms) >= 50
                {
                    let peer = self.selected_peer()?;
                    self.send_missing_data_ack(trans_id, states, mtu, peer)
                        .await?;
                    last_missing_ack_ms = now;
                }
                continue;
            }

            let (datagram, peer) = self.receive_from().await?;
            self.ensure_peer(peer)?;
            if datagram.len() < FRAME_HEADER_SIZE {
                return Err(DfileError::protocol(
                    "DFile data datagram is truncated",
                ));
            }

            if self.timeout_ms > 0 {
                inactivity_deadline = now_ms() + self.timeout_ms as u64;
            }

            let kind = datagram[0];
            if is_ignored_receive_kind(kind) {
                continue;
            }
            if kind == KIND_SETTING {
                self.send_to(&build_setting_reply(mtu, CONN_TYPE_UDP)?, peer)
                    .await?;
                continue;
            }
            if kind == KIND_HEADER {
                let header_frame = decode_frame(&datagram, Some(trans_id), SESSION_ID)?;
                let header_page = parse_header_page(&header_frame.payload)?;
                let mut header_ids: Vec<i32> =
                    header_page.files.iter().map(|f| f.file_id).collect();
                header_ids.sort_unstable();
                self.send_to(
                    &encode_frame(
                        KIND_HEADER_ACK,
                        0,
                        SESSION_ID,
                        trans_id,
                        &build_id_list(&header_ids),
                    )?,
                    peer,
                )
                .await?;
                continue;
            }
            if kind != KIND_DATA {
                return Err(DfileError::protocol(format!(
                    "Expected a DFile data frame (gotKind={} len={})",
                    kind,
                    datagram.len()
                )));
            }

            let flag = datagram[1];
            let session_id = u16::from_be_bytes([datagram[2], datagram[3]]) as u32;
            let frame_trans_id = u16::from_be_bytes([datagram[4], datagram[5]]);
            let payload_len = u16::from_be_bytes([datagram[6], datagram[7]]) as usize;
            if datagram.len() != FRAME_HEADER_SIZE + payload_len {
                return Err(DfileError::protocol(
                    "DFile frame length field disagrees with its datagram",
                ));
            }
            if session_id != SESSION_ID {
                return Err(DfileError::protocol(
                    "DFile peer returned a different session",
                ));
            }
            if frame_trans_id != trans_id {
                return Err(DfileError::protocol(
                    "DFile peer returned a different transaction",
                ));
            }

            store_data_block(
                &datagram[FRAME_HEADER_SIZE..],
                states,
                block_size,
            )?;
            received_any_data = true;

            let now = now_ms();
            if (flag & 3) == 3
                && !states.values().all(|state| state.complete())
                && now.saturating_sub(last_missing_ack_ms) >= 50
            {
                let selected = self.selected_peer()?;
                self.send_missing_data_ack(trans_id, states, mtu, selected)
                    .await?;
                last_missing_ack_ms = now;
                last_gap_check_ms = now;
            }

            if now.saturating_sub(last_gap_check_ms) >= 150 {
                last_gap_check_ms = now;
                if now.saturating_sub(last_missing_ack_ms) >= 50
                    && has_gaps_below_highest_received(states)
                {
                    let selected = self.selected_peer()?;
                    self.send_missing_data_ack(trans_id, states, mtu, selected)
                        .await?;
                    last_missing_ack_ms = now;
                }
            }
        }

        // 4) Finalize each file (temp -> atomic move) and compute SHA-256.
        let mut reserved: HashSet<String> = HashSet::new();
        let mut received_entries: Vec<(i32, ReceiveFileState)> =
            states.drain().collect();
        received_entries.sort_by_key(|(id, _)| *id);
        let mut results = Vec::with_capacity(received_entries.len());
        let mut done_ids = Vec::with_capacity(received_entries.len());
        for (file_id, mut state) in received_entries {
            done_ids.push(file_id);
            results.push(finalize_file(&mut state, &mut reserved)?);
        }

        // 5) Completion list, then tolerant type-7 wait.
        let done_payload = build_id_list(&done_ids);
        if done_payload.len() + FRAME_HEADER_SIZE > mtu as usize {
            return Err(DfileError::protocol(
                "File ID list exceeds the negotiated MTU",
            ));
        }
        let peer = self.selected_peer()?;
        self.send_to(
            &encode_frame(
                KIND_DONE,
                0,
                SESSION_ID,
                trans_id,
                &done_payload,
            )?,
            peer,
        )
        .await?;

        self.wait_for_finish(trans_id).await?;

        Ok(DfileReceiveResult {
            trans_id,
            files: results,
            protocol_complete: true,
        })
    }

    fn selected_peer(&self) -> DfileResult<SocketAddr> {
        self.peer
            .ok_or_else(|| DfileError::protocol("DFile peer is not selected"))
    }

    fn ensure_peer(&self, peer: SocketAddr) -> DfileResult<()> {
        if let Some(selected) = self.peer {
            if peer != selected {
                return Err(DfileError::protocol(
                    "DFile datagram came from an unexpected peer",
                ));
            }
        }
        Ok(())
    }

    async fn receive_from_with_timeout(
        &self,
        timeout_ms: i32,
    ) -> DfileResult<(Vec<u8>, SocketAddr)> {
        let mut buffer = vec![0u8; MAX_DATAGRAM];
        let result = match if timeout_ms > 0 {
            Some(Duration::from_millis(timeout_ms as u64))
        } else {
            None
        } {
            Some(timeout) => {
                match tokio::time::timeout(timeout, self.socket.recv_from(&mut buffer)).await {
                    Ok(result) => result,
                    Err(_) => return Err(DfileError::timeout("DFile UDP receive timed out")),
                }
            }
            None => self.socket.recv_from(&mut buffer).await,
        };
        let (length, peer) = match result {
            Ok(result) => result,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(DfileError::timeout("DFile UDP receive timed out"))
            }
            Err(error) => {
                return Err(DfileError::transport(format!(
                    "DFile UDP receive failed: {}",
                    error
                )))
            }
        };
        if length == 0 {
            return Err(DfileError::protocol("DFile UDP datagram is empty"));
        }
        buffer.truncate(length);
        Ok((buffer, peer))
    }

    async fn receive_from(&self) -> DfileResult<(Vec<u8>, SocketAddr)> {
        self.receive_from_with_timeout(self.timeout_ms).await
    }

    async fn send_to(&self, datagram: &[u8], peer: SocketAddr) -> DfileResult<()> {
        let sent = match self.socket.send_to(datagram, peer).await {
            Ok(sent) => sent,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(DfileError::timeout("DFile UDP send timed out"))
            }
            Err(error) => {
                return Err(DfileError::transport(format!(
                    "DFile UDP send failed: {}",
                    error
                )))
            }
        };
        if sent != datagram.len() {
            return Err(DfileError::transport(
                "DFile UDP datagram was sent incompletely",
            ));
        }
        Ok(())
    }

    async fn send_missing_data_ack(
        &self,
        trans_id: u16,
        states: &HashMap<i32, ReceiveFileState>,
        mtu: i32,
        peer: SocketAddr,
    ) -> DfileResult<()> {
        let max_units = std::cmp::max(
            1,
            (mtu - FRAME_HEADER_SIZE as i32 - 6) / FILE_DATA_HEADER_SIZE as i32,
        ) as usize;
        let mut missing: Vec<(u16, u32)> = Vec::new();
        let mut ids: Vec<i32> = states.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let state = &states[&id];
            if state.complete() {
                continue;
            }
            for sequence in 0..state.expected_blocks {
                if state.received[sequence] {
                    continue;
                }
                missing.push((state.file_id as u16, sequence as u32));
                if missing.len() == max_units {
                    break;
                }
            }
            if missing.len() == max_units {
                break;
            }
        }

        let mut payload = vec![0u8; 6 + missing.len() * FILE_DATA_HEADER_SIZE];
        for (index, (file_id, sequence)) in missing.iter().enumerate() {
            let at = 6 + index * FILE_DATA_HEADER_SIZE;
            payload[at..at + 2].copy_from_slice(&file_id.to_be_bytes());
            payload[at + 2..at + 6].copy_from_slice(&sequence.to_be_bytes());
        }

        self.send_to(
            &encode_frame(KIND_DATA_ACK, 0, SESSION_ID, trans_id, &payload)?,
            peer,
        )
        .await
    }

    async fn wait_for_finish(&self, trans_id: u16) -> DfileResult<()> {
        loop {
            match self
                .receive_from_with_timeout(self.finish_timeout_ms)
                .await
            {
                Ok((datagram, peer)) => {
                    if let Some(selected) = self.peer {
                        if peer != selected {
                            continue;
                        }
                    }
                    if datagram.len() < FRAME_HEADER_SIZE {
                        continue;
                    }
                    if is_ignored_receive_kind(datagram[0]) {
                        continue;
                    }
                    if datagram[0] != KIND_FINISH {
                        continue;
                    }
                    let _ = decode_frame(&datagram, Some(trans_id), SESSION_ID)?;
                    return Ok(());
                }
                Err(DfileError::Timeout(_)) => return Ok(()),
                Err(error) => return Err(error),
            }
        }
    }

    /// Reduces an incoming name to a single safe file name within the target
    /// directory. Directory components are stripped.
    pub fn try_sanitize_file_name(raw: &str) -> Option<String> {
        try_sanitize_file_name(raw)
    }
}

pub fn try_sanitize_file_name(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }

    let normalized = raw.replace('\\', "/");
    let mut name: &str = match normalized.rfind('/') {
        Some(slash) => &normalized[slash + 1..],
        None => normalized.as_str(),
    };
    name = name.trim_end_matches([' ', '.']);
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }

    for c in name.chars() {
        if (c as u32) < 32 || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0') {
            return None;
        }
    }

    if is_reserved_device_name(name) {
        return None;
    }

    Some(name.to_string())
}

fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    if stem.is_empty() {
        return false;
    }
    let upper = stem.to_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }

    if stem.len() == 4 {
        let bytes = stem.as_bytes();
        let com_or_lpt = bytes[..3].eq_ignore_ascii_case(b"COM")
            || bytes[..3].eq_ignore_ascii_case(b"LPT");
        if com_or_lpt && (b'1'..=b'9').contains(&bytes[3]) {
            return true;
        }
    }

    false
}

fn finalize_file(
    state: &mut ReceiveFileState,
    reserved: &mut HashSet<String>,
) -> DfileResult<DfileReceivedFile> {
    let digest = {
        let stream = state.stream.as_mut().ok_or_else(|| {
            DfileError::protocol("DFile temporary file is incomplete")
        })?;
        compute_sha256(stream, state.size)?
    };
    state.close();

    let safe_name = try_sanitize_file_name(&state.name).ok_or_else(|| {
        DfileError::security(format!(
            "Unsafe DFile file name rejected: {}",
            state.name
        ))
    })?;

    let final_path = resolve_unique_path(&state.directory, &safe_name, reserved)?;
    std::fs::rename(&state.temp_path, &final_path).map_err(DfileError::io)?;
    state.temp_path = PathBuf::new();
    let file_name = final_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| safe_name.clone());
    Ok(DfileReceivedFile {
        final_path: final_path.to_string_lossy().into_owned(),
        file_name,
        size: state.size,
        sha256_hex: digest,
    })
}

fn resolve_unique_path(
    directory: &Path,
    safe_name: &str,
    reserved: &mut HashSet<String>,
) -> DfileResult<PathBuf> {
    let (base_name, extension) = split_name_extension(safe_name);
    let mut candidate = safe_name.to_string();
    let mut suffix = 1;
    while reserved.contains(&candidate.to_lowercase()) || directory.join(&candidate).exists() {
        candidate = format!("{} ({}){}", base_name, suffix, extension);
        suffix += 1;
    }

    let full = full_path(&directory.join(&candidate));
    let root = full_path(directory);
    if !full.starts_with(&root) {
        return Err(DfileError::security(
            "Resolved DFile path escaped the target directory",
        ));
    }

    reserved.insert(candidate.to_lowercase());
    Ok(full)
}

fn split_name_extension(name: &str) -> (String, String) {
    if let Some(idx) = name.rfind('.') {
        if idx != name.len() - 1 {
            return (name[..idx].to_string(), name[idx..].to_string());
        }
    }
    (name.to_string(), String::new())
}

fn store_data_block(
    payload: &[u8],
    states: &mut HashMap<i32, ReceiveFileState>,
    block_size: i32,
) -> DfileResult<()> {
    if payload.len() < FILE_DATA_HEADER_SIZE {
        return Err(DfileError::protocol("DFile data frame is truncated"));
    }

    let file_id = u16::from_be_bytes([payload[0], payload[1]]) as i32;
    let sequence = u32::from_be_bytes([
        payload[2],
        payload[3],
        payload[4],
        payload[5],
    ]);
    let state = states
        .get_mut(&file_id)
        .ok_or_else(|| DfileError::protocol("DFile data frame has an unknown file ID"))?;

    if sequence < state.expected_blocks as u32 && state.received[sequence as usize] {
        return Ok(());
    }
    if sequence >= state.expected_blocks as u32 {
        return Err(DfileError::protocol(
            "DFile data frame sequence is out of range",
        ));
    }

    let last = sequence == (state.expected_blocks - 1) as u32;
    let offset = sequence as i64 * block_size as i64;
    let expected_length = std::cmp::min(block_size as i64, state.size - offset) as usize;
    let data = &payload[FILE_DATA_HEADER_SIZE..];
    if data.len() != expected_length {
        return Err(DfileError::protocol(
            "DFile data length disagrees with the file size",
        ));
    }

    {
        let stream = state
            .stream
            .as_mut()
            .ok_or_else(|| DfileError::protocol("DFile temporary file is incomplete"))?;
        if state.current_position != offset as u64 {
            stream
                .seek(SeekFrom::Start(offset as u64))
                .map_err(DfileError::io)?;
        }
        stream.write_all(data).map_err(DfileError::io)?;
    }
    state.current_position = offset as u64 + data.len() as u64;

    if !state.received[sequence as usize] {
        state.received[sequence as usize] = true;
        state.received_count += 1;
        if sequence as i32 > state.highest_received {
            state.highest_received = sequence as i32;
        }
    }

    if last {
        state.end_seen = true;
    }
    Ok(())
}

fn has_gaps_below_highest_received(states: &HashMap<i32, ReceiveFileState>) -> bool {
    for state in states.values() {
        if state.complete() {
            continue;
        }
        if state.highest_received >= 0
            && state.received_count < (state.highest_received + 1) as usize
        {
            return true;
        }
    }
    false
}

fn compute_sha256(stream: &mut File, size: i64) -> DfileResult<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 81920];
    stream.seek(SeekFrom::Start(0)).map_err(DfileError::io)?;
    let mut remaining = size;
    while remaining > 0 {
        let take = std::cmp::min(buffer.len() as i64, remaining) as usize;
        let read = stream
            .read(&mut buffer[..take])
            .map_err(DfileError::io)?;
        if read == 0 {
            return Err(DfileError::protocol("DFile temporary file is incomplete"));
        }
        hasher.update(&buffer[..read]);
        remaining -= read as i64;
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn is_ignored_receive_kind(kind: u8) -> bool {
    kind == 0 || kind == KIND_DATA_ACK || kind == KIND_CONTROL
}
