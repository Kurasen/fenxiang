use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fenxiang_core::protocol::dfile::*;
use fenxiang_core::protocol::dtcp::*;
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = env::temp_dir().join(format!(
            "fenxiang-rust-dtcp-dfile-{}-{}-{}",
            std::process::id(),
            id,
            nanos
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    fn combine(&self, name: &str) -> String {
        self.path.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[track_caller]
fn check_hex(expected: &str, actual: &[u8], what: &str) {
    assert_eq!(
        expected,
        hex(actual),
        "{} mismatch:\nexpected {}\nactual   {}",
        what,
        expected,
        hex(actual)
    );
}

fn write_u16_be(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn write_u32_be(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn write_u64_be(buf: &mut [u8], offset: usize, value: u64) {
    buf[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}

// ---------------------------------------------------------------------------
// DtcpTests
// ---------------------------------------------------------------------------

const SINGLE_FILE_GOLDEN_HEX: &str = concat!(
    "00000000000004d20000000600000002000ce6b58be8af95e794b5e88491",
    "000846696c65496e666f00117b636f6e74656e743a636f6e74656e747d",
    "0006736f757263650010e68aa5e5918ae69687e6a1a32e747874",
    "00000000000004d200000001000000010010e68aa5e5918ae69687e6a1a3",
    "2e747874002d2f73746f726167652f656d756c617465642f302f446f776e",
    "6c6f61642fe68aa5e5918ae69687e6a1a32e7478740010e68aa5e5918ae6",
    "9687e6a1a32e74787400000000000004d2000c67656e6572616c2e66696c65"
);

const MULTI_FILE_GOLDEN_HEX: &str = concat!(
    "000000000010002a0000000600000002000b53796e7468657469635043",
    "000846696c65496e666f00117b636f6e74656e743a636f6e74656e747d",
    "0006736f75726365000b62617463682d6578747261",
    "000000000010002a0000000100000003",
    "0011e6b58be8af95e69687e4bbb6412e62696e",
    "001b2f7364636172642f412fe6b58be8af95e69687e4bbb6412e62696e",
    "0011e6b58be8af95e69687e4bbb6412e62696e",
    "0000000000000000000c67656e6572616c2e66696c65",
    "0010e4b8ade69687e5908de5ad972e747874",
    "001a2f7364636172642f422fe4b8ade69687e5908de5ad972e747874",
    "0010e4b8ade69687e5908de5ad972e747874",
    "0000000000100000000c67656e6572616c2e66696c65",
    "0009706c61696e2e646174",
    "00132f7364636172642f432f706c61696e2e646174",
    "0009706c61696e2e646174",
    "000000000000002a000c67656e6572616c2e66696c65"
);

fn multi_file_batch() -> Vec<PreviewFile> {
    vec![
        PreviewFile {
            file_id: 1,
            name: "测试文件A.bin".as_bytes().to_vec(),
            source_path: "/sdcard/A/测试文件A.bin".as_bytes().to_vec(),
            size: 0,
        },
        PreviewFile {
            file_id: 2,
            name: "中文名字.txt".as_bytes().to_vec(),
            source_path: "/sdcard/B/中文名字.txt".as_bytes().to_vec(),
            size: 1048576,
        },
        PreviewFile {
            file_id: 3,
            name: b"plain.dat".to_vec(),
            source_path: b"/sdcard/C/plain.dat".to_vec(),
            size: 42,
        },
    ]
}

#[test]
fn dtcp_build_preview_matches_python_golden_vector_single_chinese_file() {
    let files = vec![PreviewFile {
        file_id: 1,
        name: "报告文档.txt".as_bytes().to_vec(),
        source_path: "/storage/emulated/0/Download/报告文档.txt"
            .as_bytes()
            .to_vec(),
        size: 1234,
    }];

    let wire = build_preview("测试电脑".as_bytes(), &files, None).unwrap();
    check_hex(SINGLE_FILE_GOLDEN_HEX, &wire, "single-file DTCP preview");
}

#[test]
fn dtcp_build_preview_matches_python_golden_vector_multi_file_batch() {
    let wire = build_preview(
        b"SyntheticPC",
        &multi_file_batch(),
        Some(b"batch-extra"),
    )
    .unwrap();
    check_hex(MULTI_FILE_GOLDEN_HEX, &wire, "multi-file DTCP preview");
}

#[test]
fn dtcp_build_preview_parse_preview_round_trips_chinese_and_multi_file() {
    let files = multi_file_batch();
    let wire = build_preview(b"SyntheticPC", &files, Some(b"batch-extra")).unwrap();
    let preview = parse_preview(&wire).unwrap();

    assert_eq!(2, preview.kind, "preview record kind");
    assert_eq!(1048618, preview.total_size(), "preview total size");
    assert_eq!(
        b"SyntheticPC".as_slice(),
        preview.device_name(),
        "preview device name"
    );
    assert_eq!(4, preview.record_fields.len(), "preview base field count");
    assert_eq!(
        b"FileInfo",
        preview.record_fields[1].as_slice(),
        "preview field 1"
    );
    assert_eq!(
        b"{content:content}",
        preview.record_fields[2].as_slice(),
        "preview field 2"
    );
    assert_eq!(
        b"source",
        preview.record_fields[3].as_slice(),
        "preview field 3"
    );
    assert_eq!(b"batch-extra", preview.extra.as_slice(), "preview extra");

    assert_eq!(3, preview.entries.len(), "preview entry count");
    for (index, file) in files.iter().enumerate() {
        let entry = &preview.entries[index];
        assert_eq!(
            file.name, entry.name(),
            "entry {} name",
            index
        );
        assert_eq!(
            file.source_path,
            entry.source_path(),
            "entry {} source path",
            index
        );
        assert_eq!(
            file.name,
            entry.third(),
            "entry {} third string equals the name",
            index
        );
        assert_eq!(file.size, entry.size(), "entry {} size", index);
        assert_eq!(
            b"general.file",
            entry.tail.as_slice(),
            "entry {} tail",
            index
        );
    }

    let single = build_preview(
        "测试电脑".as_bytes(),
        &[PreviewFile {
            file_id: 1,
            name: "报告文档.txt".as_bytes().to_vec(),
            source_path: "/storage/emulated/0/Download/报告文档.txt"
                .as_bytes()
                .to_vec(),
            size: 1234,
        }],
        None,
    )
    .unwrap();
    let single_preview = parse_preview(&single).unwrap();
    assert_eq!(
        "测试电脑".as_bytes(),
        single_preview.device_name(),
        "single preview device name"
    );
    assert_eq!(1, single_preview.entries.len(), "single preview entry count");
    assert_eq!(
        "报告文档.txt".as_bytes(),
        single_preview.entries[0].name(),
        "single preview Chinese file name"
    );
    assert_eq!(1234, single_preview.entries[0].size(), "single preview size");
}

#[test]
fn dtcp_data_frame_encode_prefixes_session_length_and_token() {
    let session = b"1234".to_vec();
    let preview = build_preview(
        "测试电脑".as_bytes(),
        &[PreviewFile {
            file_id: 1,
            name: "报告文档.txt".as_bytes().to_vec(),
            source_path: "/storage/emulated/0/Download/报告文档.txt"
                .as_bytes()
                .to_vec(),
            size: 1234,
        }],
        None,
    )
    .unwrap();

    let wire = encode_data_frame(&session, &preview).unwrap();
    assert_eq!(2 + session.len() + preview.len(), wire.len(), "data frame length");
    assert_eq!(0, wire[0], "data frame session-length high byte");
    assert_eq!(session.len() as u8, wire[1], "data frame session-length low byte");
    assert_eq!(session.as_slice(), &wire[2..2 + session.len()], "data frame session token");
    assert_eq!(
        preview.as_slice(),
        &wire[2 + session.len()..],
        "data frame preview payload"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dtcp_loopback_sender_receiver_reaches_dfile_percent100() {
    let device_name = b"SyntheticPC".to_vec();
    let files = vec![PreviewFile {
        file_id: 1,
        name: "测试文件A.bin".as_bytes().to_vec(),
        source_path: "/sdcard/A/测试文件A.bin".as_bytes().to_vec(),
        size: 1048576,
    }];
    let preview = build_preview(&device_name, &files, None).unwrap();
    let expected_session = b"1234".to_vec();

    let command_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let command_addr = command_listener.local_addr().unwrap();
    let data_addr = data_listener.local_addr().unwrap();

    let expected_session_for_receiver = expected_session.clone();
    let receiver_task = tokio::spawn(async move {
        let (command_socket, _) = command_listener.accept().await.unwrap();
        let (data_socket, _) = data_listener.accept().await.unwrap();
        let mut command_receiver = DtcpCommandReceiver::with_read_timeout(command_socket, 20000);
        let mut data_receiver = DtcpDataReceiver::with_read_timeout(data_socket, 20000);

        command_receiver
            .respond_version(DTCP_VERSION_900_LINE)
            .await
            .unwrap();
        command_receiver
            .send_session(Some(&expected_session_for_receiver))
            .await
            .unwrap();
        let received = data_receiver
            .receive_preview(Some(&expected_session_for_receiver))
            .await
            .unwrap();
        // Default fully-automatic acknowledgment; never a manual prompt.
        command_receiver.acknowledge_preview().await.unwrap();
        command_receiver.receive_dfile_request().await.unwrap();
        command_receiver.send_dfile_start_ok().await.unwrap();
        command_receiver.send_dfile_percent100().await.unwrap();
        received
    });

    let command_client = TcpStream::connect(command_addr).await.unwrap();
    let data_client = TcpStream::connect(data_addr).await.unwrap();

    let mut command_sender = DtcpCommandSender::with_options(
        command_client,
        true,
        DTCP_VERSION_600_LINE,
        false,
        true,
        20000,
    )
    .unwrap();

    let peer = command_sender.exchange_version().await.unwrap();
    assert_eq!(
        DTCP_VERSION_900_LINE.trim_end_matches('\n'),
        peer.observed_line,
        "sender observed peer version line"
    );
    assert_eq!("read_then_reply", peer.order, "version exchange order");

    let session = command_sender.receive_session().await.unwrap();
    assert_eq!(expected_session, session, "sender session token");

    let mut data_sender = DtcpDataSender::new(data_client, session).unwrap();
    data_sender.send_preview(&preview).await.unwrap();

    command_sender.receive_preview_ok().await.unwrap();
    command_sender.receive_confirm().await.unwrap();
    command_sender.send_dfile_request().await.unwrap();
    let port = command_sender.receive_start_ok().await.unwrap();
    assert_eq!(
        DTCP_600_FIXED_DFILE_PORT, port,
        "DTCP-600 fixed DFile port"
    );
    assert_eq!(63127, port, "fixed DFile port is 63127");

    command_sender
        .wait_for_dfile_percent100(Duration::from_secs(20))
        .await
        .unwrap();
    assert!(
        command_sender.dfile_percent100_received(),
        "sender observed DfilePercent#100"
    );

    let received = tokio::time::timeout(Duration::from_secs(20), receiver_task)
        .await
        .expect("receiver task must finish")
        .expect("receiver task panicked");
    assert_eq!(expected_session, received.session, "receiver session token");
    assert_eq!(2, received.preview.kind, "receiver preview kind");
    assert_eq!(
        device_name.as_slice(),
        received.preview.device_name(),
        "receiver preview device name"
    );
    assert_eq!(1, received.preview.entries.len(), "receiver preview entry count");
    assert_eq!(
        files[0].name.as_slice(),
        received.preview.entries[0].name(),
        "receiver preview file name"
    );
    assert_eq!(
        files[0].source_path.as_slice(),
        received.preview.entries[0].source_path(),
        "receiver preview source path"
    );
    assert_eq!(
        1048576,
        received.preview.entries[0].size(),
        "receiver preview file size"
    );
}

// ---------------------------------------------------------------------------
// DfileTests
// ---------------------------------------------------------------------------

const SETTING_GOLDEN_HEX: &str = concat!(
    "080000000000006405c00001000000010000000000000000000000000000000400000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000",
    "000000000000000000000000000000000000000000000000000000000000000000000000"
);

const FINISH_GOLDEN_HEX: &str = "0700000000010000";
const DATA_GOLDEN_HEX: &str = "0403000012340009000100000000616263";
const HEADER_GOLDEN_HEX: &str =
    "01000000000200130001000100000000000000030005612e747874";

#[test]
fn dfile_build_setting_matches_python_golden_vector() {
    let request = build_setting_request(1472, 1).unwrap();
    assert_eq!(SETTING_FRAME_SIZE, request.len(), "setting request length");
    check_hex(SETTING_GOLDEN_HEX, &request, "setting request bytes");

    let reply = build_setting_reply(1472, 1).unwrap();
    assert_eq!(SETTING_FRAME_SIZE, reply.len(), "setting reply length");
    check_hex(
        SETTING_GOLDEN_HEX,
        &reply,
        "setting reply bytes equal the request layout",
    );
}

#[test]
fn dfile_encode_frame_matches_python_golden_vectors() {
    let finish = encode_frame(7, 0, 0, 1, &[]).unwrap();
    check_hex(FINISH_GOLDEN_HEX, &finish, "finish frame");

    let mut data_payload = vec![0u8; 6 + 3];
    write_u16_be(&mut data_payload, 0, 1);
    write_u32_be(&mut data_payload, 2, 0);
    data_payload[6..9].copy_from_slice(b"abc");
    let data = encode_frame(4, 3, 0, 0x1234, &data_payload).unwrap();
    check_hex(DATA_GOLDEN_HEX, &data, "data frame");

    let header_payload = build_header_payload(1, &[(1, 3, b"a.txt".to_vec())]);
    let header = encode_frame(1, 0, 0, 2, &header_payload).unwrap();
    check_hex(HEADER_GOLDEN_HEX, &header, "header frame");
}

#[test]
fn dfile_decode_frame_round_trips_and_validates() {
    let payload = vec![9u8, 8, 7, 6];
    let frame = encode_frame(4, 1, 0, 0x0102, &payload).unwrap();
    let decoded = decode_frame(&frame, Some(0x0102), SESSION_ID).unwrap();
    assert_eq!(4, decoded.kind, "decoded kind");
    assert_eq!(1, decoded.flag, "decoded flag");
    assert_eq!(0, decoded.session_id, "decoded session");
    assert_eq!(0x0102, decoded.trans_id, "decoded transaction");
    assert_eq!(payload, decoded.payload, "decoded payload");

    let err = decode_frame(&frame, Some(0x0103), SESSION_ID).unwrap_err();
    assert_eq!("DfileProtocolException", err.type_name());
    let err = decode_frame(&frame[..frame.len() - 1], None, SESSION_ID).unwrap_err();
    assert_eq!("DfileProtocolException", err.type_name());
}

#[test]
fn dfile_parse_setting_reply_accepts_108_and_111_rejects_oversize_and_malformed() {
    let reply = build_setting_reply(1472, 1).unwrap();

    let parsed = parse_setting_reply(&reply, true).unwrap();
    assert_eq!(1472, parsed.mtu, "108 B setting reply MTU");
    assert_eq!(1, parsed.conn_type, "108 B setting reply conn_type");
    assert_eq!("udp", parsed.transport, "108 B setting reply transport");
    assert_eq!(1, parsed.version, "108 B setting reply version");

    let strict = parse_setting_reply(&reply, false).unwrap();
    assert_eq!(1472, strict.mtu, "frozen 108 B parse MTU");

    // Extended live reply (Mate 80: 111 B, declared 103).
    let mut extended = reply.clone();
    write_u16_be(&mut extended, 6, 103);
    extended.resize(111, 0);
    let ext_parsed = parse_setting_reply(&extended, true).unwrap();
    assert_eq!(1472, ext_parsed.mtu, "111 B extended setting reply MTU");
    assert_eq!(1, ext_parsed.conn_type, "111 B extended setting reply conn_type");
    let err = parse_setting_reply(&extended, false).unwrap_err();
    assert_eq!("DfileSettingException", err.type_name());

    // Oversize (>256 bytes) is always rejected in extended mode.
    let mut oversize = vec![0u8; 257];
    oversize[0] = 0x08;
    write_u16_be(&mut oversize, 6, 249);
    let err = parse_setting_reply(&oversize, true).unwrap_err();
    assert_eq!("DfileSettingException", err.type_name());

    let mut bad_header = reply.clone();
    bad_header[0] = 0x00;
    let err = parse_setting_reply(&bad_header, true).unwrap_err();
    assert_eq!("DfileSettingException", err.type_name());

    let mut bad_declared = reply.clone();
    write_u16_be(&mut bad_declared, 6, 99);
    let err = parse_setting_reply(&bad_declared, true).unwrap_err();
    assert_eq!("DfileSettingException", err.type_name());

    let mut bad_conn_type = reply.clone();
    write_u16_be(&mut bad_conn_type, 10, 2);
    let err = parse_setting_reply(&bad_conn_type, true).unwrap_err();
    assert_eq!("DfileSettingException", err.type_name());
}

async fn run_loopback(
    source_paths: Vec<String>,
    target_directory: &str,
    trans_id: u16,
) -> (DfileSendResult, DfileReceiveResult) {
    let receiver_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = receiver_socket.local_addr().unwrap().port();
    let sender_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender_socket
        .connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();

    let mut receiver =
        DfileUdpReceiver::new(receiver_socket, target_directory, 20000, 3000).unwrap();
    let mut sender = DfileUdpSender::new(sender_socket, "127.0.0.1", 20000, None).unwrap();

    let (received, sent) = tokio::join!(
        receiver.receive_files(),
        sender.send_files(&source_paths, trans_id)
    );
    let sent = sent.expect("sender failed");
    let received = received.expect("receiver failed");
    (sent, received)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dfile_loopback_sender_receiver_transfers_two_file_batch() {
    let source = TempDir::new();
    let target = TempDir::new();

    let chinese_bytes = "这是测试文件的内容 content".as_bytes().to_vec();
    let mut data_bytes = vec![0u8; 4096];
    for (index, value) in data_bytes.iter_mut().enumerate() {
        *value = (index * 7 + 3) as u8;
    }

    let chinese_path = source.combine("测试文件.txt");
    let data_path = source.combine("data.bin");
    std::fs::write(&chinese_path, &chinese_bytes).unwrap();
    std::fs::write(&data_path, &data_bytes).unwrap();

    let (sent, received) = run_loopback(
        vec![chinese_path, data_path],
        &target.path(),
        1,
    )
    .await;

    assert!(sent.protocol_complete, "sender reports ProtocolComplete");
    assert!(received.protocol_complete, "receiver reports ProtocolComplete");
    assert_eq!(2, sent.files.len(), "sender file count");
    assert_eq!(2, received.files.len(), "receiver file count");

    let expected_sha = [sha256_hex(&chinese_bytes), sha256_hex(&data_bytes)];
    let expected_bytes = [chinese_bytes, data_bytes];
    let expected_names = ["测试文件.txt", "data.bin"];

    for index in 0..2 {
        assert_eq!(
            expected_names[index], sent.files[index].name,
            "sender file {} name",
            index
        );
        assert_eq!(
            expected_bytes[index].len() as i64, sent.files[index].size,
            "sender file {} size",
            index
        );
        assert_eq!(
            expected_sha[index], sent.files[index].sha256_hex,
            "sender file {} sha256",
            index
        );

        assert_eq!(
            expected_names[index], received.files[index].file_name,
            "receiver file {} name",
            index
        );
        assert_eq!(
            expected_bytes[index].len() as i64, received.files[index].size,
            "receiver file {} size",
            index
        );
        assert_eq!(
            expected_sha[index], received.files[index].sha256_hex,
            "receiver file {} sha256",
            index
        );

        let on_disk = std::fs::read(&received.files[index].final_path).unwrap();
        assert_eq!(
            expected_bytes[index], on_disk,
            "on-disk bytes for file {}",
            index
        );
        assert_eq!(
            Path::new(&target.path()).join(expected_names[index]),
            PathBuf::from(&received.files[index].final_path),
            "final path for file {}",
            index
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dfile_loopback_data_ack_retransmit_recovers_dropped_blocks() {
    let source = TempDir::new();
    const MTU: i32 = 1472;
    const BLOCK_SIZE: i32 = MTU - FRAME_HEADER_SIZE as i32 - FILE_DATA_HEADER_SIZE as i32;
    const CONTENT_LENGTH: usize = 10 * 1024;
    const TRANS_ID: u16 = 0x2A2B;
    const DROPPED_SEQUENCE: u32 = 2;

    let mut content = vec![0u8; CONTENT_LENGTH];
    for (index, value) in content.iter_mut().enumerate() {
        *value = (index * 13 + 7) as u8;
    }
    let source_path = source.combine("retransmit.bin");
    std::fs::write(&source_path, &content).unwrap();
    let expected_sha = sha256_hex(&content);

    let expected_blocks = (CONTENT_LENGTH + BLOCK_SIZE as usize - 1) / BLOCK_SIZE as usize;
    assert!(
        expected_blocks >= 8,
        "retransmit test file must span at least eight blocks"
    );
    let last_sequence = (expected_blocks - 1) as u32;

    let receiver_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = receiver_socket.local_addr().unwrap().port();

    let receiver_task = tokio::spawn(async move {
        let mut scratch = vec![0u8; 65535];

        // Setting handshake.
        let (length, from) = receiver_socket.recv_from(&mut scratch).await.unwrap();
        if length < FRAME_HEADER_SIZE || scratch[0] != KIND_SETTING {
            panic!("retransmit receiver expected a setting request");
        }
        let reply = build_setting_reply(MTU, CONN_TYPE_UDP).unwrap();
        receiver_socket.send_to(&reply, from).await.unwrap();

        // Header page -> per-file acknowledgement.
        let (length, from) = receiver_socket.recv_from(&mut scratch).await.unwrap();
        let header = decode_frame(&scratch[..length], Some(TRANS_ID), SESSION_ID).unwrap();
        if header.kind != KIND_HEADER || header.payload.len() < 14 {
            panic!("retransmit receiver expected a header page");
        }
        let node_count = u16::from_be_bytes([header.payload[0], header.payload[1]]);
        let header_file_id = u16::from_be_bytes([header.payload[2], header.payload[3]]);
        let header_size = u64::from_be_bytes([
            header.payload[4],
            header.payload[5],
            header.payload[6],
            header.payload[7],
            header.payload[8],
            header.payload[9],
            header.payload[10],
            header.payload[11],
        ]) as i64;
        if node_count != 1
            || header_file_id != 1
            || header_size != CONTENT_LENGTH as i64
        {
            panic!("retransmit receiver got unexpected header metadata");
        }

        let id_list = vec![0u8, 1];
        let ack = encode_frame(KIND_HEADER_ACK, 0, SESSION_ID, TRANS_ID, &id_list).unwrap();
        receiver_socket.send_to(&ack, from).await.unwrap();

        // Data phase: intentionally drop sequence 2 and the final block.
        let mut received = vec![0u8; CONTENT_LENGTH];
        let mut stored = vec![false; expected_blocks];
        let mut initial_seen = vec![false; expected_blocks];
        let mut initial_seen_count = 0usize;
        let mut stored_count = 0usize;
        let mut ack_sent = false;
        let mut retransmitted: Vec<u32> = Vec::new();

        loop {
            let (length, from) = receiver_socket.recv_from(&mut scratch).await.unwrap();
            if length < FRAME_HEADER_SIZE {
                continue;
            }
            let kind = scratch[0];
            if matches!(kind, 0 | KIND_DATA_ACK | KIND_CONTROL | KIND_SETTING) {
                continue;
            }
            if kind != KIND_DATA {
                continue;
            }

            let frame =
                decode_frame(&scratch[..length], Some(TRANS_ID), SESSION_ID).unwrap();
            if frame.payload.len() < FILE_DATA_HEADER_SIZE {
                panic!("retransmit receiver got a truncated data frame");
            }
            let file_id = u16::from_be_bytes([frame.payload[0], frame.payload[1]]);
            let sequence = u32::from_be_bytes([
                frame.payload[2],
                frame.payload[3],
                frame.payload[4],
                frame.payload[5],
            ]);
            if file_id != 1 || sequence >= expected_blocks as u32 {
                panic!("retransmit receiver got an out-of-range data frame");
            }

            let offset = sequence as usize * BLOCK_SIZE as usize;
            let expected_take =
                std::cmp::min(BLOCK_SIZE as usize, CONTENT_LENGTH - offset);
            let expected_flag = if sequence == last_sequence {
                3u8
            } else if sequence == 0 {
                0u8
            } else {
                1u8
            };
            if frame.flag != expected_flag {
                panic!("retransmitted data flag disagrees with the block rule");
            }
            if frame.payload.len() - FILE_DATA_HEADER_SIZE != expected_take {
                panic!("retransmitted data length disagrees with the block size");
            }

            let store = |seq: u32,
                         payload: &[u8],
                         received: &mut Vec<u8>,
                         stored: &mut Vec<bool>,
                         stored_count: &mut usize| {
                let offset = seq as usize * BLOCK_SIZE as usize;
                let take =
                    std::cmp::min(BLOCK_SIZE as usize, CONTENT_LENGTH - offset);
                received[offset..offset + take]
                    .copy_from_slice(&payload[FILE_DATA_HEADER_SIZE..FILE_DATA_HEADER_SIZE + take]);
                stored[seq as usize] = true;
                *stored_count += 1;
            };

            if !ack_sent {
                if initial_seen[sequence as usize] {
                    panic!("sender duplicated an initial data block");
                }
                initial_seen[sequence as usize] = true;
                initial_seen_count += 1;

                if sequence != DROPPED_SEQUENCE && sequence != last_sequence {
                    store(
                        sequence,
                        &frame.payload,
                        &mut received,
                        &mut stored,
                        &mut stored_count,
                    );
                }

                if initial_seen_count == expected_blocks {
                    let missing: Vec<u32> = (0..expected_blocks)
                        .filter(|&index| !stored[index])
                        .map(|index| index as u32)
                        .collect();
                    if missing.len() != 2
                        || !missing.contains(&DROPPED_SEQUENCE)
                        || !missing.contains(&last_sequence)
                    {
                        panic!(
                            "retransmit receiver did not drop exactly the expected two blocks"
                        );
                    }

                    let mut feedback = vec![0u8; 6 + missing.len() * 6];
                    for (unit, seq) in missing.iter().enumerate() {
                        let at = 6 + unit * 6;
                        write_u16_be(&mut feedback, at, 1);
                        write_u32_be(&mut feedback, at + 2, *seq);
                    }
                    let ack = encode_frame(
                        KIND_DATA_ACK,
                        0,
                        SESSION_ID,
                        TRANS_ID,
                        &feedback,
                    )
                    .unwrap();
                    receiver_socket.send_to(&ack, from).await.unwrap();
                    ack_sent = true;
                }
            } else {
                retransmitted.push(sequence);
                if !stored[sequence as usize] {
                    store(
                        sequence,
                        &frame.payload,
                        &mut received,
                        &mut stored,
                        &mut stored_count,
                    );
                }
            }

            if ack_sent && stored_count == expected_blocks {
                let done = vec![0u8, 1];
                let frame =
                    encode_frame(KIND_DONE, 0, SESSION_ID, TRANS_ID, &done).unwrap();
                receiver_socket.send_to(&frame, from).await.unwrap();
                break;
            }
        }

        (received, retransmitted)
    });

    let sender_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender_socket
        .connect(SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let mut sender = DfileUdpSender::new(sender_socket, "127.0.0.1", 20000, None).unwrap();
    let sent = sender
        .send_files(std::slice::from_ref(&source_path), TRANS_ID)
        .await
        .expect("sender failed");

    let (reassembled, retransmitted) = tokio::time::timeout(
        Duration::from_secs(30),
        receiver_task,
    )
    .await
    .expect("retransmit receiver thread must finish")
    .expect("retransmit receiver panicked");

    assert_eq!(1, sent.files.len(), "sender file count");
    assert_eq!(
        expected_sha, sent.files[0].sha256_hex,
        "sender SHA-256 is unchanged by retransmission"
    );
    assert!(
        retransmitted.contains(&DROPPED_SEQUENCE),
        "sender automatically retransmitted the dropped second block"
    );
    assert!(
        retransmitted.contains(&last_sequence),
        "sender automatically retransmitted the dropped final block"
    );
    assert_eq!(
        2,
        retransmitted.len(),
        "sender retransmitted exactly the two missing blocks"
    );

    assert_eq!(
        expected_sha,
        sha256_hex(&reassembled),
        "reassembled SHA-256 matches the source"
    );
    assert_eq!(content, reassembled, "reassembled bytes match the source byte for byte");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dfile_loopback_repeated_name_avoids_collision() {
    let source_a = TempDir::new();
    let source_b = TempDir::new();
    let target = TempDir::new();

    let content_a = b"first version".to_vec();
    let content_b = b"second version, different length".to_vec();
    let path_a = source_a.combine("same.txt");
    let path_b = source_b.combine("same.txt");
    std::fs::write(&path_a, &content_a).unwrap();
    std::fs::write(&path_b, &content_b).unwrap();

    let (_, first) = run_loopback(vec![path_a], &target.path(), 1).await;
    assert_eq!("same.txt", first.files[0].file_name, "first delivery keeps its name");
    assert_eq!(
        content_a,
        std::fs::read(target.path.join("same.txt")).unwrap(),
        "first delivery content"
    );

    let (_, second) = run_loopback(vec![path_b], &target.path(), 2).await;
    assert_eq!(
        "same (1).txt", second.files[0].file_name,
        "second delivery gets a (1) suffix"
    );
    assert_eq!(
        content_a,
        std::fs::read(target.path.join("same.txt")).unwrap(),
        "original file is not overwritten"
    );
    assert_eq!(
        content_b,
        std::fs::read(target.path.join("same (1).txt")).unwrap(),
        "collision file content"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dfile_loopback_malicious_traversal_file_name_stays_inside_target() {
    let root = TempDir::new();
    let target_dir = root.path.join("nest").join("downloads");
    std::fs::create_dir_all(&target_dir).unwrap();
    let target_dir_str = target_dir.to_string_lossy().into_owned();

    let data = b"traversal-payload".to_vec();
    let expected_sha = sha256_hex(&data);
    const TRANS_ID: u16 = 7;

    let receiver_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = receiver_socket.local_addr().unwrap().port();

    let receiver = DfileUdpReceiver::new(receiver_socket, &target_dir_str, 20000, 3000).unwrap();
    let receiver_task = tokio::spawn(async move {
        let mut receiver = receiver;
        receiver.receive_files().await
    });

    let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let mut scratch = vec![0u8; 65535];

    async fn recv_timeout(
        socket: &UdpSocket,
        scratch: &mut [u8],
    ) -> Result<(usize, SocketAddr), tokio::time::error::Elapsed> {
        tokio::time::timeout(
            Duration::from_millis(10000),
            socket.recv_from(scratch),
        )
        .await
        .map(|r| r.unwrap())
    }

    // Setting handshake.
    let setting = build_setting_request(1472, 1).unwrap();
    rogue.send_to(&setting, destination).await.unwrap();
    let _ = recv_timeout(&rogue, &mut scratch).await.unwrap();

    // Header with a path-traversal name.
    let malicious_name = b"../../evil.txt".to_vec();
    let header_payload =
        build_header_payload(1, &[(1, data.len() as i64, malicious_name)]);
    let header_frame =
        encode_frame(KIND_HEADER, 0, SESSION_ID, TRANS_ID, &header_payload).unwrap();
    rogue.send_to(&header_frame, destination).await.unwrap();
    let _ = recv_timeout(&rogue, &mut scratch).await.unwrap(); // header ack

    // One data block (single block, last -> flag 3).
    let mut data_payload = vec![0u8; FILE_DATA_HEADER_SIZE + data.len()];
    write_u16_be(&mut data_payload, 0, 1);
    write_u32_be(&mut data_payload, 2, 0);
    data_payload[6..].copy_from_slice(&data);
    let data_frame =
        encode_frame(KIND_DATA, 3, SESSION_ID, TRANS_ID, &data_payload).unwrap();
    rogue.send_to(&data_frame, destination).await.unwrap();
    let _ = recv_timeout(&rogue, &mut scratch).await.unwrap(); // done

    // Finish.
    let finish = encode_frame(KIND_FINISH, 0, SESSION_ID, TRANS_ID, &[]).unwrap();
    rogue.send_to(&finish, destination).await.unwrap();

    let received = tokio::time::timeout(Duration::from_secs(30), receiver_task)
        .await
        .expect("receiver thread must finish")
        .expect("receiver panicked")
        .expect("receiver failed");

    assert_eq!(1, received.files.len(), "one sanitized file");
    let file = &received.files[0];
    assert_eq!(
        "evil.txt", file.file_name,
        "traversal name reduced to a single segment"
    );
    assert_eq!(expected_sha, file.sha256_hex, "sanitized content hash");

    let inside = std::path::absolute(target_dir.join("evil.txt")).unwrap();
    assert_eq!(
        inside,
        std::path::absolute(Path::new(&file.final_path)).unwrap(),
        "final path stays inside target directory"
    );
    assert!(inside.exists(), "sanitized file is written inside the target");
    assert_eq!(
        data,
        std::fs::read(&inside).unwrap(),
        "sanitized file content"
    );

    let escaped = std::path::absolute(target_dir.join("..").join("..").join("evil.txt"))
        .unwrap();
    assert!(!escaped.exists(), "nothing is written outside the target directory");
    assert!(
        !root.path.join("evil.txt").exists(),
        "no traversal file at the temp root"
    );
}

#[test]
fn dfile_sanitize_file_name_defends_traversal() {
    assert_eq!(
        Some("evil.txt".to_string()),
        try_sanitize_file_name("../../evil.txt"),
        "forward-slash traversal is cleaned"
    );
    assert_eq!(
        Some("evil.txt".to_string()),
        try_sanitize_file_name("..\\..\\evil.txt"),
        "backslash traversal is cleaned"
    );
    assert_eq!(
        Some("ok.txt".to_string()),
        try_sanitize_file_name("sub/dir/ok.txt"),
        "nested path is reduced"
    );
    assert_eq!(
        Some("测试文件.txt".to_string()),
        try_sanitize_file_name("测试文件.txt"),
        "Chinese name is allowed"
    );

    assert!(try_sanitize_file_name("..").is_none(), "bare .. is rejected");
    assert!(try_sanitize_file_name("...").is_none(), "dots-only is rejected");
    assert!(try_sanitize_file_name("").is_none(), "empty is rejected");
    assert!(
        try_sanitize_file_name("bad\0name.txt").is_none(),
        "NUL is rejected"
    );
    assert!(
        try_sanitize_file_name("bad|name.txt").is_none(),
        "reserved char is rejected"
    );

    let root = Path::new(&env::temp_dir()).join("dfile-roottest");
    let cleaned = try_sanitize_file_name("../../evil.txt").unwrap();
    let contained = std::path::absolute(root.join(&cleaned)).unwrap();
    let root_full = std::path::absolute(&root).unwrap();
    let root_with_separator = format!(
        "{}{}",
        root_full.to_string_lossy(),
        std::path::MAIN_SEPARATOR
    );
    assert!(
        contained
            .to_string_lossy()
            .starts_with(&root_with_separator),
        "cleaned name resolves inside the root directory"
    );
}

fn build_header_payload(
    node_count: usize,
    files: &[(i32, i64, Vec<u8>)],
) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(64);
    let mut count = [0u8; 2];
    count.copy_from_slice(&(node_count as u16).to_be_bytes());
    buffer.extend_from_slice(&count);

    for (id, size, name) in files {
        let mut record = [0u8; 12];
        write_u16_be(&mut record, 0, *id as u16);
        write_u64_be(&mut record, 2, *size as u64);
        write_u16_be(&mut record, 10, name.len() as u16);
        buffer.extend_from_slice(&record);
        buffer.extend_from_slice(name);
    }

    buffer
}
