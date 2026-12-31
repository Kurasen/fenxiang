//! Port of Fenxiang.Core.Protocol.DtcpProtocol.cs.
//!
//! DTCP preview codec and the initiator/responder command/data channel
//! helpers. All sockets are owned by the Rust structs and released on drop.

use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------------------------------------------------------------------------
// Constants / line tokens (copied from DtcpProtocol.cs)
// ---------------------------------------------------------------------------

pub const DTCP_VERSION_600_LINE: &str = concat!("Hua", "wei.DTCP.Version:600\n");
pub const DTCP_VERSION_900_LINE: &str = concat!("Hua", "wei.DTCP.Version:900\n");
pub const DTCP_600_FIXED_DFILE_PORT: i32 = 63127;
pub const PREVIEW_OK_LINE: &str = "previewOK";
pub const CONFIRM_LINE: &str = "confirm";
pub const DFILE_REQUEST_LINE: &str = "dfileCreateSocketServerReq";
pub const DFILE_START_OK_LINE: &str = "DfileStartServerOk";
pub const DFILE_PERCENT_100_LINE: &str = "DfilePercent#100";
pub const DFILE_FINISH_OK_LINE: &str = "DfileFinishOk";
pub const FINISH_LINE: &str = "finish";
pub const FINISH_OK_LINE: &str = "finishOK";

const MAX_COMMAND_LINE: usize = 128;
const SESSION_BYTES: usize = 4;
const MAX_SESSION_BYTES: usize = 16;
#[allow(dead_code)]
const READ_CHUNK: usize = 4096;
#[allow(dead_code)]
const NEWLINE: [u8; 1] = [0x0a];

const PEER_VERSION_PREFIX: &str = concat!("Hua", "wei.DTCP.Version:");
#[allow(dead_code)]
const PEER_VERSION_TOKENS: [&str; 3] = [
    concat!("Hua", "wei.DTCP.Version:600"),
    concat!("Hua", "wei.DTCP.Version:800"),
    concat!("Hua", "wei.DTCP.Version:900"),
];
const REJECT_LINES: [&str; 3] = ["reject", "rejectOK", "cancel"];

// ---------------------------------------------------------------------------
// Errors (mirroring the C# DTCP exception hierarchy)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DtcpError {
    Dtcp(String),
    Codec(String),
    Protocol(String),
    State(String),
    Eof(String),
    Timeout(String),
    PeerRejected(String),
    Argument(String),
    OutOfRange(String),
}

impl DtcpError {
    pub fn dtcp(message: impl Into<String>) -> Self {
        DtcpError::Dtcp(message.into())
    }

    pub fn codec(message: impl Into<String>) -> Self {
        DtcpError::Codec(message.into())
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        DtcpError::Protocol(message.into())
    }

    pub fn state(message: impl Into<String>) -> Self {
        DtcpError::State(message.into())
    }

    pub fn eof(message: impl Into<String>) -> Self {
        DtcpError::Eof(message.into())
    }

    pub fn timeout(message: impl Into<String>) -> Self {
        DtcpError::Timeout(message.into())
    }

    pub fn peer_rejected(message: impl Into<String>) -> Self {
        DtcpError::PeerRejected(message.into())
    }

    /// `new ArgumentException(message, paramName)` — .NET appends the
    /// parameter name to `Message`.
    pub fn argument(message: impl AsRef<str>, param_name: &str) -> Self {
        DtcpError::Argument(format!("{} (Parameter '{}')", message.as_ref(), param_name))
    }

    /// `new ArgumentOutOfRangeException(paramName, message)`.
    pub fn out_of_range(param_name: &str, message: impl AsRef<str>) -> Self {
        DtcpError::OutOfRange(format!("{} (Parameter '{}')", message.as_ref(), param_name))
    }

    pub fn message(&self) -> &str {
        match self {
            DtcpError::Dtcp(m)
            | DtcpError::Codec(m)
            | DtcpError::Protocol(m)
            | DtcpError::State(m)
            | DtcpError::Eof(m)
            | DtcpError::Timeout(m)
            | DtcpError::PeerRejected(m)
            | DtcpError::Argument(m)
            | DtcpError::OutOfRange(m) => m,
        }
    }

    /// Equivalent of `ex.GetType().Name` in C#.
    pub fn type_name(&self) -> &'static str {
        match self {
            DtcpError::Dtcp(_) => "DtcpException",
            DtcpError::Codec(_) => "DtcpCodecException",
            DtcpError::Protocol(_) => "DtcpProtocolException",
            DtcpError::State(_) => "DtcpStateException",
            DtcpError::Eof(_) => "DtcpEofException",
            DtcpError::Timeout(_) => "DtcpTimeoutException",
            DtcpError::PeerRejected(_) => "DtcpPeerRejectedException",
            DtcpError::Argument(_) => "ArgumentException",
            DtcpError::OutOfRange(_) => "ArgumentOutOfRangeException",
        }
    }
}

impl fmt::Display for DtcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for DtcpError {}

pub type DtcpResult<T> = Result<T, DtcpError>;

// ---------------------------------------------------------------------------
// Preview model and codec
// ---------------------------------------------------------------------------

pub const MAX_FILES: usize = 500;
pub const MAX_STRING: usize = 65535;
pub const MAX_BLOB: usize = 16 * 1024 * 1024;
pub const MAX_PREVIEW: usize = 64 * 1024 * 1024;
pub const MAX_DFILE_FILE_SIZE: i64 = 0x7FFFFFFFFF;
pub const PREFIX_U32_CAPTURED: u32 = 6;
pub const RECORD_VALUE_U32_CAPTURED: u32 = 1;

const FILE_INFO_FIELD: &[u8] = b"FileInfo";
const CONTENT_FIELD: &[u8] = b"{content:content}";
const SOURCE_FIELD: &[u8] = b"source";
const TAIL_FIELD: &[u8] = b"general.file";

/// One local file in a DTCP preview batch (file_id must be 1..N).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewFile {
    pub file_id: i32,
    pub name: Vec<u8>,
    pub source_path: Vec<u8>,
    pub size: i64,
}

/// One decoded preview file entry (name, source path, tail, size).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcpPreviewEntry {
    pub fields: Vec<Vec<u8>>,
    pub value_u64: i64,
    pub tail: Vec<u8>,
}

impl DtcpPreviewEntry {
    pub fn name(&self) -> &[u8] {
        self.fields.get(0).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn source_path(&self) -> &[u8] {
        self.fields.get(1).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn third(&self) -> &[u8] {
        self.fields.get(2).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn size(&self) -> i64 {
        self.value_u64
    }
}

/// Strictly decoded DTCP preview payload; not authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcpPreview {
    pub prefix_u64: u64,
    pub prefix_u32: u32,
    pub kind: i32,
    pub record_fields: Vec<Vec<u8>>,
    pub extra: Vec<u8>,
    pub record_value_u64: u64,
    pub record_value_u32: u32,
    pub blob: Vec<u8>,
    pub entries: Vec<DtcpPreviewEntry>,
}

impl DtcpPreview {
    pub fn device_name(&self) -> &[u8] {
        self.record_fields
            .get(0)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    pub fn total_size(&self) -> i64 {
        self.prefix_u64 as i64
    }

    pub fn authenticated(&self) -> bool {
        false
    }

    pub fn identity_bound(&self) -> bool {
        false
    }

    pub fn paired(&self) -> bool {
        false
    }
}

fn check_string(value: &[u8], name: &str) -> DtcpResult<()> {
    if value.is_empty() || value.len() > MAX_STRING {
        return Err(DtcpError::argument(
            format!("{} must contain 1..65535 bytes", name),
            name,
        ));
    }
    Ok(())
}

fn write_u16(buffer: &mut Vec<u8>, value: usize) {
    buffer.push((value >> 8) as u8);
    buffer.push(value as u8);
}

fn write_u32(buffer: &mut Vec<u8>, value: u32) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn write_u64(buffer: &mut Vec<u8>, value: u64) {
    buffer.extend_from_slice(&value.to_be_bytes());
}

fn write_string(buffer: &mut Vec<u8>, value: &[u8]) {
    write_u16(buffer, value.len());
    buffer.extend_from_slice(value);
}

/// Builds the captured kind=2 preview using the captured prefix/record
/// constants. `extra == None` uses the single-file default (file name).
pub fn build_preview(
    device_name: &[u8],
    files: &[PreviewFile],
    extra: Option<&[u8]>,
) -> DtcpResult<Vec<u8>> {
    build_preview_with(
        device_name,
        files,
        extra,
        PREFIX_U32_CAPTURED,
        RECORD_VALUE_U32_CAPTURED,
    )
}

/// Builds a preview with explicit prefix_u32 / record value_u32 values.
pub fn build_preview_with(
    device_name: &[u8],
    files: &[PreviewFile],
    extra: Option<&[u8]>,
    prefix_u32: u32,
    record_value_u32: u32,
) -> DtcpResult<Vec<u8>> {
    check_string(device_name, "DTCP preview device name")?;
    if files.is_empty() {
        return Err(DtcpError::argument(
            "DTCP preview requires at least one file",
            "files",
        ));
    }
    if files.len() > MAX_FILES {
        return Err(DtcpError::argument(
            "DTCP preview supports at most 500 files",
            "files",
        ));
    }

    let mut total_size: i64 = 0;
    for (index, item) in files.iter().enumerate() {
        if item.file_id != (index as i32) + 1 {
            return Err(DtcpError::argument(
                "DTCP preview file order must match the DFile file_id order 1..N",
                "files",
            ));
        }
        check_string(&item.name, "DTCP preview file name")?;
        check_string(&item.source_path, "DTCP preview source path")?;
        if item.size < 0 || item.size > MAX_DFILE_FILE_SIZE {
            return Err(DtcpError::argument(
                "DTCP preview file size is outside the DFile range",
                "files",
            ));
        }
        total_size += item.size;
        if total_size > MAX_DFILE_FILE_SIZE {
            return Err(DtcpError::argument(
                "DTCP preview total size is outside the DFile range",
                "files",
            ));
        }
    }

    let extra_value: &[u8] = match extra {
        None => {
            if files.len() != 1 {
                return Err(DtcpError::argument(
                    "Multi-file DTCP preview extra field semantics are unverified; pass extra explicitly",
                    "extra",
                ));
            }
            &files[0].name
        }
        Some(value) => {
            check_string(value, "DTCP preview extra value")?;
            value
        }
    };

    let mut buffer = Vec::with_capacity(256);
    write_u64(&mut buffer, total_size as u64);
    write_u32(&mut buffer, prefix_u32);
    write_u32(&mut buffer, 2);
    write_string(&mut buffer, device_name);
    write_string(&mut buffer, FILE_INFO_FIELD);
    write_string(&mut buffer, CONTENT_FIELD);
    write_string(&mut buffer, SOURCE_FIELD);
    write_string(&mut buffer, extra_value);
    write_u64(&mut buffer, total_size as u64);
    write_u32(&mut buffer, record_value_u32);
    write_u32(&mut buffer, files.len() as u32);
    for item in files {
        write_string(&mut buffer, &item.name);
        write_string(&mut buffer, &item.source_path);
        write_string(&mut buffer, &item.name);
        write_u64(&mut buffer, item.size as u64);
        write_string(&mut buffer, TAIL_FIELD);
    }

    match parse_preview(&buffer) {
        Ok(_) => Ok(buffer),
        Err(DtcpError::Codec(_)) => Err(DtcpError::protocol(
            "Built DTCP preview is not a complete captured preview",
        )),
        Err(other) => Err(other),
    }
}

/// Strictly decodes a complete preview payload with the captured big-endian
/// layout. Rejects truncation and trailing bytes.
pub fn parse_preview(payload: &[u8]) -> DtcpResult<DtcpPreview> {
    if payload.len() > MAX_PREVIEW {
        return Err(DtcpError::codec(
            "DTCP preview exceeds the local size limit",
        ));
    }

    let mut reader = PreviewReader::new(payload);
    let preview = match reader.read_all() {
        Ok(value) => value,
        Err(ReaderError::Incomplete) => {
            return Err(DtcpError::codec("truncated DTCP preview payload"))
        }
        Err(ReaderError::Codec(message)) => return Err(DtcpError::codec(message)),
    };

    if reader.pos != payload.len() {
        return Err(DtcpError::codec(format!(
            "trailing bytes in DTCP preview at offset 0x{:x}",
            reader.pos
        )));
    }
    Ok(preview)
}

/// Returns the exact byte count of a complete preview at the start of `data`,
/// or `None` while the payload is still incomplete. Structural codec failures
/// (oversized blob / entry count) are returned as `Err(DtcpError::Codec(..))`.
pub(crate) fn try_measure_preview(data: &[u8]) -> DtcpResult<Option<usize>> {
    let mut reader = PreviewReader::new(data);
    match reader.read_all() {
        Ok(_) => Ok(Some(reader.pos)),
        Err(ReaderError::Incomplete) => Ok(None),
        Err(ReaderError::Codec(message)) => Err(DtcpError::codec(message)),
    }
}

enum ReaderError {
    Incomplete,
    Codec(String),
}

struct PreviewReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PreviewReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn need(&self, size: usize) -> Result<(), ReaderError> {
        if self.pos + size > self.data.len() {
            Err(ReaderError::Incomplete)
        } else {
            Ok(())
        }
    }

    fn u16(&mut self) -> Result<u16, ReaderError> {
        self.need(2)?;
        let value = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, ReaderError> {
        self.need(4)?;
        let value = u32::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(value)
    }

    fn u64(&mut self) -> Result<u64, ReaderError> {
        self.need(8)?;
        let mut value: u64 = 0;
        for index in 0..8 {
            value = (value << 8) | self.data[self.pos + index] as u64;
        }
        self.pos += 8;
        Ok(value)
    }

    fn bytes(&mut self, size: usize) -> Result<Vec<u8>, ReaderError> {
        self.need(size)?;
        let result = self.data[self.pos..self.pos + size].to_vec();
        self.pos += size;
        Ok(result)
    }

    fn string(&mut self) -> Result<Vec<u8>, ReaderError> {
        let size = self.u16()? as usize;
        self.bytes(size)
    }

    fn read_all(&mut self) -> Result<DtcpPreview, ReaderError> {
        let prefix_u64 = self.u64()?;
        let prefix_u32 = self.u32()?;
        let kind = self.u32()? as i32;

        let mut fields = Vec::with_capacity(4);
        for _ in 0..4 {
            fields.push(self.string()?);
        }

        let mut extra = Vec::new();
        let mut record_u64: u64 = 0;
        let mut record_u32: u32 = 0;
        let mut blob = Vec::new();

        if kind == 1 || kind == 2 {
            extra = self.string()?;
            record_u64 = self.u64()?;
            record_u32 = self.u32()?;
            if kind == 1 {
                let blob_size = self.u32()? as usize;
                if blob_size > MAX_BLOB {
                    return Err(ReaderError::Codec(
                        "DTCP preview blob exceeds the local size limit".to_string(),
                    ));
                }
                blob = self.bytes(blob_size)?;
            }
        } else if kind == 3 {
            extra = self.string()?;
        }

        let count = self.u32()? as usize;
        if count > MAX_FILES {
            return Err(ReaderError::Codec(
                "DTCP preview entry count exceeds 500".to_string(),
            ));
        }

        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let mut entry_fields = Vec::with_capacity(3);
            for _ in 0..3 {
                entry_fields.push(self.string()?);
            }
            let entry_u64 = self.u64()? as i64;
            let tail = self.string()?;
            entries.push(DtcpPreviewEntry {
                fields: entry_fields,
                value_u64: entry_u64,
                tail,
            });
        }

        Ok(DtcpPreview {
            prefix_u64,
            prefix_u32,
            kind,
            record_fields: fields,
            extra,
            record_value_u64: record_u64,
            record_value_u32: record_u32,
            blob,
            entries,
        })
    }
}

// ---------------------------------------------------------------------------
// Session token helpers
// ---------------------------------------------------------------------------

pub fn is_valid_session(session: &[u8]) -> bool {
    if session.is_empty() {
        return false;
    }
    if session.len() == SESSION_BYTES && session.iter().all(|b| b.is_ascii_digit()) {
        return true;
    }
    is_signed_session(session)
}

fn is_signed_session(session: &[u8]) -> bool {
    let mut cursor = 0usize;
    let mut negative = false;
    if session[0] == b'-' {
        negative = true;
        cursor = 1;
        if session.len() == 1 {
            return false;
        }
    }

    let digits = session.len() - cursor;
    if !(1..=11).contains(&digits) {
        return false;
    }

    let mut magnitude: i64 = 0;
    for &b in &session[cursor..] {
        if !b.is_ascii_digit() {
            return false;
        }
        magnitude = (magnitude * 10) + (b - b'0') as i64;
    }

    let value = if negative { -magnitude } else { magnitude };
    (i32::MIN as i64..=i32::MAX as i64).contains(&value)
}

// ---------------------------------------------------------------------------
// Wire utilities and buffered line IO
// ---------------------------------------------------------------------------

fn ascii_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| if c.is_ascii() { c as u8 } else { b'?' })
        .collect()
}

fn ascii_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| if b < 0x80 { b as char } else { '?' })
        .collect()
}

fn map_io(error: &std::io::Error) -> DtcpError {
    if error.kind() == std::io::ErrorKind::TimedOut {
        DtcpError::timeout("DTCP channel read exceeded the explicit diagnostic timeout")
    } else {
        DtcpError::protocol(format!("DTCP channel transport failed: {}", error))
    }
}

fn is_reject(line: &str) -> bool {
    REJECT_LINES.iter().any(|&reject| line == reject)
}

fn is_peer_version_token(line: &str) -> bool {
    if line.is_empty() || !line.starts_with(PEER_VERSION_PREFIX) {
        return false;
    }
    let suffix = &line[PEER_VERSION_PREFIX.len()..];
    if !(3..=4).contains(&suffix.len()) {
        return false;
    }
    suffix.bytes().all(|b| b.is_ascii_digit())
}

fn check_not_rejected(line: &str) -> DtcpResult<()> {
    if is_reject(line) {
        return Err(DtcpError::peer_rejected(format!(
            "DTCP peer answered {}",
            line
        )));
    }
    Ok(())
}

async fn read_with_timeout(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    timeout_ms: Option<u64>,
) -> DtcpResult<usize> {
    let result = match timeout_ms {
        Some(ms) => match tokio::time::timeout(
            Duration::from_millis(ms),
            stream.read(buffer),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => {
                return Err(DtcpError::timeout(
                    "DTCP channel read exceeded the explicit diagnostic timeout",
                ))
            }
        },
        None => stream.read(buffer).await,
    };
    result.map_err(|error| map_io(&error))
}

struct DtcpLineBuffer {
    buffer: [u8; 512],
    start: usize,
    end: usize,
}

impl DtcpLineBuffer {
    fn new() -> Self {
        Self {
            buffer: [0u8; 512],
            start: 0,
            end: 0,
        }
    }

    async fn read_line(
        &mut self,
        stream: &mut TcpStream,
        max_line: usize,
        timeout_ms: Option<u64>,
    ) -> DtcpResult<String> {
        loop {
            for index in self.start..self.end {
                if self.buffer[index] != b'\n' {
                    continue;
                }
                let length = index - self.start;
                if length + 1 > max_line {
                    return Err(DtcpError::protocol(
                        "DTCP command line exceeds the local bound",
                    ));
                }
                let line = ascii_string(&self.buffer[self.start..self.start + length]);
                self.start = index + 1;
                return Ok(line);
            }

            if self.end - self.start > max_line {
                return Err(DtcpError::protocol(
                    "DTCP command line exceeds the local bound without a newline",
                ));
            }
            if self.start > 0 {
                let remaining = self.end - self.start;
                self.buffer.copy_within(self.start..self.end, 0);
                self.end = remaining;
                self.start = 0;
            }
            if self.end >= self.buffer.len() {
                return Err(DtcpError::protocol(
                    "DTCP command line exceeds the local buffer",
                ));
            }

            let (read, next_end) = {
                let available = self.buffer.len() - self.end;
                let read = read_with_timeout(
                    stream,
                    &mut self.buffer[self.end..self.end + available],
                    timeout_ms,
                )
                .await?;
                (read, self.end)
            };
            if read == 0 {
                return Err(DtcpError::eof(
                    "DTCP channel closed before the expected line",
                ));
            }
            self.end = next_end + read;
        }
    }

    async fn write(
        &mut self,
        stream: &mut TcpStream,
        data: &[u8],
        timeout_ms: Option<u64>,
    ) -> DtcpResult<()> {
        let write_future = async {
            stream.write_all(data).await?;
            stream.flush().await?;
            Ok::<(), std::io::Error>(())
        };
        let result = match timeout_ms {
            Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), write_future).await {
                Ok(result) => result,
                Err(_) => {
                    return Err(DtcpError::timeout(
                        "DTCP channel read exceeded the explicit diagnostic timeout",
                    ))
                }
            },
            None => write_future.await,
        };
        result.map_err(|error| map_io(&error))
    }

    async fn write_token(
        &mut self,
        stream: &mut TcpStream,
        token: &str,
        timeout_ms: Option<u64>,
    ) -> DtcpResult<()> {
        let mut wire = ascii_bytes(token);
        wire.push(b'\n');
        self.write(stream, &wire, timeout_ms).await
    }
}

// ---------------------------------------------------------------------------
// Command sender (initiator)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcpPeerVersion {
    pub observed_line: String,
    pub order: String,
    pub accepted: bool,
}

impl DtcpPeerVersion {
    pub fn authenticated(&self) -> bool {
        false
    }

    pub fn identity_bound(&self) -> bool {
        false
    }

    pub fn paired(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DtcpDataFrameData {
    pub session: Vec<u8>,
    pub preview: DtcpPreview,
}

impl DtcpDataFrameData {
    pub fn authenticated(&self) -> bool {
        false
    }

    pub fn identity_bound(&self) -> bool {
        false
    }

    pub fn paired(&self) -> bool {
        false
    }
}

pub struct DtcpCommandSender {
    stream: TcpStream,
    buffer: DtcpLineBuffer,
    peer_version_first: bool,
    reply_version_line: String,
    allow_signed_session: bool,
    dtcp600_fixed_port: bool,
    read_timeout_ms: Option<u64>,
    phase: String,
    peer_version_line: Option<String>,
    session: Option<Vec<u8>>,
    dfile_port: i32,
    dfile_percent100: bool,
}

impl DtcpCommandSender {
    pub fn new(stream: TcpStream) -> DtcpResult<Self> {
        Self::with_options(
            stream,
            true,
            DTCP_VERSION_600_LINE,
            false,
            false,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_options(
        stream: TcpStream,
        peer_version_first: bool,
        reply_version_line: &str,
        allow_signed_session: bool,
        dtcp600_fixed_port: bool,
        read_timeout_ms: i32,
    ) -> DtcpResult<Self> {
        if reply_version_line != DTCP_VERSION_600_LINE
            && reply_version_line != DTCP_VERSION_900_LINE
        {
            return Err(DtcpError::argument(
                "replyVersionLine must be DtcpVersion600Line or DtcpVersion900Line",
                "replyVersionLine",
            ));
        }

        Ok(Self {
            stream,
            buffer: DtcpLineBuffer::new(),
            peer_version_first,
            reply_version_line: reply_version_line.to_string(),
            allow_signed_session,
            dtcp600_fixed_port,
            read_timeout_ms: if read_timeout_ms > 0 {
                Some(read_timeout_ms as u64)
            } else {
                None
            },
            phase: "initial".to_string(),
            peer_version_line: None,
            session: None,
            dfile_port: -1,
            dfile_percent100: false,
        })
    }

    pub fn phase(&self) -> &str {
        &self.phase
    }

    pub fn session(&self) -> Option<&[u8]> {
        self.session.as_deref()
    }

    pub fn dfile_port(&self) -> i32 {
        self.dfile_port
    }

    pub fn peer_version_line(&self) -> Option<&str> {
        self.peer_version_line.as_deref()
    }

    pub fn dfile_percent100_received(&self) -> bool {
        self.dfile_percent100
    }

    pub fn authenticated(&self) -> bool {
        false
    }

    pub fn identity_bound(&self) -> bool {
        false
    }

    pub fn paired(&self) -> bool {
        false
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    pub async fn exchange_version(&mut self) -> DtcpResult<DtcpPeerVersion> {
        self.require_phase("initial", "DTCP version exchange")?;
        let result = self.exchange_version_inner().await;
        match result {
            Ok((line, order)) => {
                self.peer_version_line = Some(line.clone());
                self.phase = "version".to_string();
                Ok(DtcpPeerVersion {
                    observed_line: line,
                    order: order.to_string(),
                    accepted: true,
                })
            }
            Err(error) => {
                self.phase = "failed".to_string();
                Err(error)
            }
        }
    }

    async fn exchange_version_inner(&mut self) -> DtcpResult<(String, &'static str)> {
        if self.peer_version_first {
            let line = self
                .buffer
                .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
                .await?;
            check_not_rejected(&line)?;
            if !is_peer_version_token(&line) {
                return Err(DtcpError::protocol(
                    "Peer DTCP version line is outside the mirrored allowlist",
                ));
            }
            self.buffer
                .write(
                    &mut self.stream,
                    &ascii_bytes(&self.reply_version_line),
                    self.read_timeout_ms,
                )
                .await?;
            Ok((line, "read_then_reply"))
        } else {
            self.buffer
                .write(
                    &mut self.stream,
                    &ascii_bytes(&self.reply_version_line),
                    self.read_timeout_ms,
                )
                .await?;
            let line = self
                .buffer
                .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
                .await?;
            check_not_rejected(&line)?;
            if !is_peer_version_token(&line) {
                return Err(DtcpError::protocol(
                    "Peer DTCP version line is outside the mirrored allowlist",
                ));
            }
            Ok((line, "reply_then_read"))
        }
    }

    pub async fn receive_session(&mut self) -> DtcpResult<Vec<u8>> {
        self.require_phase("version", "DTCP session read")?;
        let result = self.receive_session_inner().await;
        match result {
            Ok(token) => {
                self.session = Some(token.clone());
                self.phase = "session".to_string();
                Ok(token)
            }
            Err(error) => {
                self.phase = "failed".to_string();
                Err(error)
            }
        }
    }

    async fn receive_session_inner(&mut self) -> DtcpResult<Vec<u8>> {
        let line = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
            .await?;
        check_not_rejected(&line)?;

        if self.allow_signed_session {
            let token = ascii_bytes(&line);
            if !is_valid_session(&token) || token.len() > 12 {
                return Err(DtcpError::protocol(
                    "DTCP signed session line must be an optional-sign decimal integer",
                ));
            }
            Ok(token)
        } else {
            if line.len() != SESSION_BYTES || !line.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DtcpError::protocol(
                    "DTCP session line must be exactly four ASCII digits and a newline",
                ));
            }
            Ok(ascii_bytes(&line))
        }
    }

    pub async fn receive_preview_ok(&mut self) -> DtcpResult<()> {
        self.require_phase("session", "DTCP previewOK read")?;
        let result = self.receive_preview_ok_inner().await;
        match result {
            Ok(()) => {
                self.phase = "preview_ok".to_string();
                Ok(())
            }
            Err(error) => {
                self.phase = "failed".to_string();
                Err(error)
            }
        }
    }

    async fn receive_preview_ok_inner(&mut self) -> DtcpResult<()> {
        let line = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
            .await?;
        check_not_rejected(&line)?;
        if line != PREVIEW_OK_LINE {
            return Err(DtcpError::protocol("Expected the captured previewOK line"));
        }
        Ok(())
    }

    pub async fn receive_confirm(&mut self) -> DtcpResult<()> {
        self.require_phase("preview_ok", "DTCP confirm read")?;
        let result = self.receive_confirm_inner().await;
        match result {
            Ok(()) => {
                self.phase = "confirmed".to_string();
                Ok(())
            }
            Err(error) => {
                self.phase = "failed".to_string();
                Err(error)
            }
        }
    }

    async fn receive_confirm_inner(&mut self) -> DtcpResult<()> {
        let line = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
            .await?;
        check_not_rejected(&line)?;
        if line != CONFIRM_LINE {
            return Err(DtcpError::protocol("Expected the captured confirm line"));
        }
        Ok(())
    }

    pub async fn send_dfile_request(&mut self) -> DtcpResult<Vec<u8>> {
        self.require_phase("confirmed", "DTCP dfile server request")?;
        let result = self
            .buffer
            .write_token(&mut self.stream, DFILE_REQUEST_LINE, self.read_timeout_ms)
            .await;
        match result {
            Ok(()) => {
                self.phase = "dfile_requested".to_string();
                let mut wire = ascii_bytes(DFILE_REQUEST_LINE);
                wire.push(b'\n');
                Ok(wire)
            }
            Err(error) => {
                self.phase = "failed".to_string();
                Err(error)
            }
        }
    }

    /// Reads `Negotiate#<port>` (the DTCP-600 flow skips it).
    pub async fn receive_negotiate(&mut self) -> DtcpResult<i32> {
        self.require_phase("dfile_requested", "DTCP Negotiate port read")?;
        let result = self.receive_negotiate_inner().await;
        match result {
            Ok(port) => {
                self.dfile_port = port;
                self.phase = "negotiated".to_string();
                Ok(port)
            }
            Err(error) => {
                self.phase = "failed".to_string();
                Err(error)
            }
        }
    }

    async fn receive_negotiate_inner(&mut self) -> DtcpResult<i32> {
        let line = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
            .await?;
        check_not_rejected(&line)?;
        let prefix = "Negotiate#";
        if !line.starts_with(prefix) {
            return Err(DtcpError::protocol(
                "DTCP Negotiate line must be exactly Negotiate#<port>",
            ));
        }
        let digits = &line[prefix.len()..];
        if !(1..=5).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DtcpError::protocol(
                "DTCP Negotiate port must be 1..5 ASCII digits",
            ));
        }
        let port: i32 = digits.parse().map_err(|_| {
            DtcpError::protocol("DTCP Negotiate port must be 1..5 ASCII digits")
        })?;
        if !(1..=65535).contains(&port) {
            return Err(DtcpError::protocol("DTCP Negotiate port must be 1..65535"));
        }
        if port.to_string() != digits {
            return Err(DtcpError::protocol(
                "DTCP Negotiate port must use canonical decimal digits",
            ));
        }
        Ok(port)
    }

    /// Reads `DfileStartServerOk` and returns the DFile port.
    pub async fn receive_start_ok(&mut self) -> DtcpResult<i32> {
        if self.dtcp600_fixed_port {
            self.require_phase("dfile_requested", "DTCP DfileStartServerOk read")?;
        } else {
            self.require_phase("negotiated", "DTCP DfileStartServerOk read")?;
        }

        let result = self.receive_start_ok_inner().await;
        if let Err(error) = result {
            self.phase = "failed".to_string();
            return Err(error);
        }

        if self.dtcp600_fixed_port {
            self.dfile_port = DTCP_600_FIXED_DFILE_PORT;
        }
        self.phase = "started".to_string();
        Ok(self.dfile_port)
    }

    async fn receive_start_ok_inner(&mut self) -> DtcpResult<()> {
        let line = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
            .await?;
        check_not_rejected(&line)?;
        if line != DFILE_START_OK_LINE {
            return Err(DtcpError::protocol(
                "Expected the captured DfileStartServerOk line",
            ));
        }
        Ok(())
    }

    /// Waits (bounded by `timeout`) until the receiver sends `DfilePercent#100`.
    pub async fn wait_for_dfile_percent100(&mut self, timeout: Duration) -> DtcpResult<()> {
        self.require_phase("started", "DTCP DfilePercent#100 wait")?;
        if timeout.is_zero() {
            return Err(DtcpError::out_of_range(
                "timeout",
                "DTCP wait timeout must be a positive duration",
            ));
        }

        let ms_f = (timeout.as_secs_f64() * 1000.0).ceil();
        let milliseconds = ms_f.min(i32::MAX as f64) as u64;
        loop {
            let line = self
                .buffer
                .read_line(&mut self.stream, MAX_COMMAND_LINE, Some(milliseconds))
                .await?;
            check_not_rejected(&line)?;
            if line == DFILE_PERCENT_100_LINE {
                self.dfile_percent100 = true;
                return Ok(());
            }
            if line.starts_with("DfilePercent#") {
                continue;
            }
            return Err(DtcpError::protocol(format!(
                "Unexpected line while waiting for DfilePercent#100: {}",
                line
            )));
        }
    }

    fn require_phase(&self, allowed: &str, action: &str) -> DtcpResult<()> {
        if self.phase == "failed" {
            return Err(DtcpError::state(
                "DTCP command channel already failed; construct a new exchange",
            ));
        }
        if self.phase != allowed {
            return Err(DtcpError::state(format!(
                "{} is not allowed in DTCP command phase {}",
                action, self.phase
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Data sender (initiator)
// ---------------------------------------------------------------------------

/// Builds the data-port frame (session length + session + preview).
pub fn encode_data_frame(session: &[u8], preview: &[u8]) -> DtcpResult<Vec<u8>> {
    if !is_valid_session(session) || session.len() > MAX_SESSION_BYTES {
        return Err(DtcpError::argument(
            "DTCP data frame session token is invalid",
            "session",
        ));
    }
    if preview.is_empty() {
        return Err(DtcpError::argument(
            "DTCP preview must not be empty",
            "preview",
        ));
    }

    let mut wire = Vec::with_capacity(2 + session.len() + preview.len());
    wire.extend_from_slice(&(session.len() as u16).to_be_bytes());
    wire.extend_from_slice(session);
    wire.extend_from_slice(preview);
    Ok(wire)
}

pub struct DtcpDataSender {
    stream: TcpStream,
    session: Vec<u8>,
    used: bool,
    write_timeout_ms: Option<u64>,
}

impl DtcpDataSender {
    pub fn new(stream: TcpStream, session: Vec<u8>) -> DtcpResult<Self> {
        Self::with_write_timeout(stream, session, 0)
    }

    pub fn with_write_timeout(
        stream: TcpStream,
        session: Vec<u8>,
        write_timeout_ms: i32,
    ) -> DtcpResult<Self> {
        if !is_valid_session(&session) {
            return Err(DtcpError::argument(
                "DTCP data sender session must be a valid session token",
                "session",
            ));
        }
        Ok(Self {
            stream,
            session,
            used: false,
            write_timeout_ms: if write_timeout_ms > 0 {
                Some(write_timeout_ms as u64)
            } else {
                None
            },
        })
    }

    pub fn session(&self) -> &[u8] {
        &self.session
    }

    /// Writes exactly one preview frame; the permit is one-shot.
    pub async fn send_preview(&mut self, preview: &[u8]) -> DtcpResult<()> {
        if preview.is_empty() {
            return Err(DtcpError::argument(
                "DTCP preview must not be empty",
                "preview",
            ));
        }
        if preview.len() > MAX_PREVIEW {
            return Err(DtcpError::argument(
                "DTCP preview exceeds the local size limit",
                "preview",
            ));
        }
        if self.used {
            return Err(DtcpError::state(
                "DTCP data sender already wrote its one preview frame",
            ));
        }

        let decoded = parse_preview(preview)?;
        if decoded.kind != 2 {
            return Err(DtcpError::protocol(
                "DTCP preview record kind must be the captured 2",
            ));
        }

        let wire = encode_data_frame(&self.session, preview)?;
        self.used = true;
        let write_future = async {
            self.stream.write_all(&wire).await?;
            self.stream.flush().await?;
            Ok::<(), std::io::Error>(())
        };
        let result = match self.write_timeout_ms {
            Some(ms) => match tokio::time::timeout(Duration::from_millis(ms), write_future).await {
                Ok(result) => result,
                Err(_) => {
                    return Err(DtcpError::timeout(
                        "DTCP channel read exceeded the explicit diagnostic timeout",
                    ))
                }
            },
            None => write_future.await,
        };
        result.map_err(|error| map_io(&error))
    }
}

// ---------------------------------------------------------------------------
// Command receiver (responder)
// ---------------------------------------------------------------------------

pub struct DtcpCommandReceiver {
    stream: TcpStream,
    buffer: DtcpLineBuffer,
    read_timeout_ms: Option<u64>,
}

impl DtcpCommandReceiver {
    pub fn new(stream: TcpStream) -> Self {
        Self::with_read_timeout(stream, 0)
    }

    pub fn with_read_timeout(stream: TcpStream, read_timeout_ms: i32) -> Self {
        Self {
            stream,
            buffer: DtcpLineBuffer::new(),
            read_timeout_ms: if read_timeout_ms > 0 {
                Some(read_timeout_ms as u64)
            } else {
                None
            },
        }
    }

    /// Sends our version line first, then reads and validates the peer reply.
    pub async fn respond_version(&mut self, version_line: &str) -> DtcpResult<String> {
        if version_line != DTCP_VERSION_600_LINE && version_line != DTCP_VERSION_900_LINE {
            return Err(DtcpError::argument(
                "versionLine must be DtcpVersion600Line or DtcpVersion900Line",
                "versionLine",
            ));
        }

        self.buffer
            .write(
                &mut self.stream,
                &ascii_bytes(version_line),
                self.read_timeout_ms,
            )
            .await?;
        let line = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
            .await?;
        check_not_rejected(&line)?;
        if !is_peer_version_token(&line) {
            return Err(DtcpError::protocol(
                "Peer DTCP version line is outside the mirrored allowlist",
            ));
        }
        Ok(line)
    }

    /// Sends the four-digit (default `1234`) session line.
    pub async fn send_session(&mut self, session: Option<&[u8]>) -> DtcpResult<Vec<u8>> {
        let session = session.unwrap_or(b"1234");
        if !is_valid_session(session) || session.len() > MAX_SESSION_BYTES {
            return Err(DtcpError::argument(
                "DTCP session token is invalid",
                "session",
            ));
        }
        let mut wire = Vec::with_capacity(session.len() + 1);
        wire.extend_from_slice(session);
        wire.push(b'\n');
        self.buffer
            .write(&mut self.stream, &wire, self.read_timeout_ms)
            .await?;
        Ok(session.to_vec())
    }

    pub async fn send_preview_ok(&mut self) -> DtcpResult<()> {
        self.buffer
            .write_token(&mut self.stream, PREVIEW_OK_LINE, self.read_timeout_ms)
            .await
    }

    pub async fn send_confirm(&mut self) -> DtcpResult<()> {
        self.buffer
            .write_token(&mut self.stream, CONFIRM_LINE, self.read_timeout_ms)
            .await
    }

    /// Automatic previewOK + confirm; there is no manual confirmation path.
    pub async fn acknowledge_preview(&mut self) -> DtcpResult<()> {
        self.send_preview_ok().await?;
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.send_confirm().await
    }

    pub async fn receive_dfile_request(&mut self) -> DtcpResult<String> {
        let line = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, self.read_timeout_ms)
            .await?;
        check_not_rejected(&line)?;
        if line != DFILE_REQUEST_LINE {
            return Err(DtcpError::protocol(
                "Expected the captured dfileCreateSocketServerReq line",
            ));
        }
        Ok(line)
    }

    pub async fn send_dfile_start_ok(&mut self) -> DtcpResult<()> {
        self.buffer
            .write_token(&mut self.stream, DFILE_START_OK_LINE, self.read_timeout_ms)
            .await
    }

    pub async fn send_dfile_negotiate(&mut self, port: i32) -> DtcpResult<()> {
        if !(1..=65535).contains(&port) {
            return Err(DtcpError::out_of_range("port", "DFile port is invalid"));
        }
        let line = format!("Negotiate#{}\n", port);
        self.buffer
            .write(
                &mut self.stream,
                &ascii_bytes(&line),
                self.read_timeout_ms,
            )
            .await
    }

    pub async fn send_dfile_percent100(&mut self) -> DtcpResult<()> {
        self.buffer
            .write_token(&mut self.stream, DFILE_PERCENT_100_LINE, self.read_timeout_ms)
            .await
    }

    pub async fn send_dfile_finish_ok(&mut self) -> DtcpResult<()> {
        self.buffer
            .write_token(&mut self.stream, DFILE_FINISH_OK_LINE, self.read_timeout_ms)
            .await
    }

    pub async fn send_finish_ok(&mut self) -> DtcpResult<()> {
        self.buffer
            .write_token(&mut self.stream, FINISH_OK_LINE, self.read_timeout_ms)
            .await
    }

    /// Best-effort completion handshake for peers that send `finish`.
    pub async fn try_respond_to_peer_finish(&mut self, timeout_ms: i32) {
        let timeout = if timeout_ms > 0 {
            Some(timeout_ms as u64)
        } else {
            None
        };
        if let Ok(line) = self
            .buffer
            .read_line(&mut self.stream, MAX_COMMAND_LINE, timeout)
            .await
        {
            if line == FINISH_LINE {
                let _ = self.send_finish_ok().await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Data receiver (responder)
// ---------------------------------------------------------------------------

pub struct DtcpDataReceiver {
    stream: TcpStream,
    read_timeout_ms: Option<u64>,
}

impl DtcpDataReceiver {
    pub fn new(stream: TcpStream) -> Self {
        Self::with_read_timeout(stream, 0)
    }

    pub fn with_read_timeout(stream: TcpStream, read_timeout_ms: i32) -> Self {
        Self {
            stream,
            read_timeout_ms: if read_timeout_ms > 0 {
                Some(read_timeout_ms as u64)
            } else {
                None
            },
        }
    }

    /// Reads and parses one preview frame, verifying the session token.
    pub async fn receive_preview(
        &mut self,
        expected_session: Option<&[u8]>,
    ) -> DtcpResult<DtcpDataFrameData> {
        let mut header = [0u8; 2];
        self.read_exactly(&mut header).await?;
        let session_length = ((header[0] as usize) << 8) | header[1] as usize;
        if !(1..=MAX_SESSION_BYTES).contains(&session_length) {
            return Err(DtcpError::protocol(
                "DTCP data frame session-length field is outside the local bound",
            ));
        }

        let mut session = vec![0u8; session_length];
        self.read_exactly(&mut session).await?;

        let mut trimmed_length = session_length;
        while trimmed_length > 0
            && matches!(session[trimmed_length - 1], b'\r' | b'\n')
        {
            trimmed_length -= 1;
        }
        session.truncate(trimmed_length);

        if !is_valid_session(&session) {
            return Err(DtcpError::protocol(
                "DTCP data frame session token is invalid",
            ));
        }
        if let Some(expected) = expected_session {
            if session.as_slice() != expected {
                return Err(DtcpError::protocol(format!(
                    "DTCP data frame session token does not match the command session (gotLen={} expLen={})",
                    session.len(),
                    expected.len()
                )));
            }
        }

        let mut accumulated: Vec<u8> = Vec::with_capacity(256);
        let mut preview_length = 0usize;
        loop {
            let measured = match try_measure_preview(&accumulated) {
                Ok(Some(length)) => {
                    preview_length = length;
                    true
                }
                Ok(None) => false,
                Err(DtcpError::Codec(_)) => false,
                Err(other) => return Err(other),
            };
            let measured = measured && accumulated.len() >= preview_length;

            if measured {
                break;
            }

            if accumulated.len() > MAX_PREVIEW {
                return Err(DtcpError::protocol(
                    "DTCP data-frame preview exceeds the local size limit",
                ));
            }

            if !accumulated.is_empty() && !self.poll_readable_500ms().await {
                return Ok(unrecognized_preview_fallback(session));
            }

            let mut chunk = [0u8; 1024];
            let read = self.read_up_to(&mut chunk).await?;
            if read == 0 {
                if !accumulated.is_empty() {
                    return Ok(unrecognized_preview_fallback(session));
                }
                return Err(DtcpError::eof(
                    "DTCP data channel closed before a complete preview",
                ));
            }
            accumulated.extend_from_slice(&chunk[..read]);
        }

        let preview_bytes = accumulated[..preview_length].to_vec();
        match parse_preview(&preview_bytes) {
            Ok(preview) => {
                if !(1..=3).contains(&preview.kind) {
                    return Err(DtcpError::protocol(
                        "DTCP data-frame preview record kind must be one of the captured 1/2/3",
                    ));
                }
                Ok(DtcpDataFrameData { session, preview })
            }
            Err(DtcpError::Codec(_)) => Ok(unrecognized_preview_fallback(session)),
            Err(other) => Err(other),
        }
    }

    async fn poll_readable_500ms(&self) -> bool {
        matches!(
            tokio::time::timeout(Duration::from_millis(500), self.stream.readable()).await,
            Ok(Ok(()))
        )
    }

    async fn read_up_to(&mut self, destination: &mut [u8]) -> DtcpResult<usize> {
        let result = match self.read_timeout_ms {
            Some(ms) => match tokio::time::timeout(
                Duration::from_millis(ms),
                self.stream.read(destination),
            )
            .await
            {
                Ok(result) => result,
                Err(_) => {
                    return Err(DtcpError::timeout(
                        "DTCP channel read exceeded the explicit diagnostic timeout",
                    ))
                }
            },
            None => self.stream.read(destination).await,
        };
        result.map_err(|error| map_io(&error))
    }

    async fn read_exactly(&mut self, destination: &mut [u8]) -> DtcpResult<()> {
        let mut offset = 0usize;
        while offset < destination.len() {
            let read = self.read_up_to(&mut destination[offset..]).await?;
            if read == 0 {
                return Err(DtcpError::eof(
                    "DTCP data channel closed before the frame header",
                ));
            }
            offset += read;
        }
        Ok(())
    }
}


fn unrecognized_preview_fallback(session: Vec<u8>) -> DtcpDataFrameData {
    DtcpDataFrameData {
        session,
        preview: DtcpPreview {
            prefix_u64: 0,
            prefix_u32: 0,
            kind: 2,
            record_fields: Vec::new(),
            extra: Vec::new(),
            record_value_u64: 0,
            record_value_u32: 0,
            blob: Vec::new(),
            entries: Vec::new(),
        },
    }
}
