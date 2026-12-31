use fenxiang_core::auth::AuthKeyBundle;
use fenxiang_core::protocol::ble_adv::*;
use fenxiang_core::protocol::ccmp::*;
use fenxiang_core::protocol::control_crypto::*;
use fenxiang_core::protocol::handshake::*;
use fenxiang_core::protocol::p2p_codec::*;
use fenxiang_core::protocol::rsa_codec::*;
use fenxiang_core::protocol::socket_exchange::*;
use fenxiang_core::protocol::{ProtocolError, ProtocolResult};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

#[track_caller]
fn check_hex(expected: &str, actual: &[u8], what: &str) {
    assert_eq!(
        expected,
        hex(actual),
        "{} mismatch: expected {}, got {}",
        what,
        expected,
        hex(actual)
    );
}

#[track_caller]
fn expect_arg<T>(r: ProtocolResult<T>, what: &str) {
    match r {
        Err(e) => assert!(
            e.is_argument_exception(),
            "{}: expected ArgumentException family, got {:?}",
            what,
            e
        ),
        Ok(_) => panic!("{}: expected error, got Ok", what),
    }
}

#[track_caller]
fn expect_unsupported<T: std::fmt::Debug>(r: ProtocolResult<T>, what: &str) {
    match r {
        Err(ProtocolError::Unsupported(_)) => {}
        other => panic!(
            "{}: expected UnsupportedControlExchangeException, got {:?}",
            what, other
        ),
    }
}

#[track_caller]
fn expect_cmp<T: std::fmt::Debug>(r: ProtocolResult<T>, what: &str) {
    match r {
        Err(e)
            if matches!(
                e,
                ProtocolError::Ccmp(_)
                    | ProtocolError::Incomplete(_)
                    | ProtocolError::Unsupported(_)
            ) => {}
        other => panic!("{}: expected CcmpException, got {:?}", what, other),
    }
}

fn synthetic_keys() -> AuthKeyBundle {
    AuthKeyBundle::new(
        unhex("0102030405060708090a0b0c0d0e0f10"),
        unhex("1112131415161718191a1b1c1d1e1f20"),
        unhex("2122232425262728292a2b2c2d2e2f30"),
        unhex("3132333435363738393a3b3c3d3e3f40"),
    )
    .unwrap()
}

fn synthetic_sender8() -> Vec<u8> {
    unhex("0011223344556677")
}

fn synthetic_context32() -> Vec<u8> {
    unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
}

fn synthetic_seed16() -> Vec<u8> {
    unhex("202122232425262728292a2b2c2d2e2f")
}

fn summary() -> Vec<u8> {
    unhex("010203040506")
}

fn synthetic_public() -> Vec<u8> {
    (0u8..32).collect()
}

// ---------------------------------------------------------------------------
// BleAdvertisementBuilderTests
// ---------------------------------------------------------------------------

const PASSIVE_FRAME_HEX: &str = "0e50f800000001000106010203040506";
const PASSIVE_RAW_HEX: &str = "13ff7d020e50f800000001000106010203040506";
const ACTIVE_FRAME_HEX: &str = "0e900001000100000006010203040506";
const ACTIVE_RAW_HEX: &str = "13ff7d020e900001000100000006010203040506";
const SECURE_FRAME_HEX: &str = "1ef41341af864f792990bbee1f036c20ff7224b44ff6";
const SECURE_RAW_HEX: &str = "191635fe1ef41341af864f792990bbee1f036c20ff7224b44ff6";
const NAME_FRAME_HEX: &str = "0f52e58d8ee4b8bae6b58be8af95536861726558";
const NAME_RAW_HEX: &str = "171635fe0f52e58d8ee4b8bae6b58be8af95536861726558";

#[test]
fn adv_passive_frame_byte_exact() {
    let frame = build_passive_adv_frame(&summary()).unwrap();
    check_hex(PASSIVE_FRAME_HEX, &frame, "passive 0x0E inner frame");
    let raw = build_passive_adv_raw_section(&summary()).unwrap();
    check_hex(PASSIVE_RAW_HEX, &raw, "passive 0x0E raw AD section");
}

#[test]
fn adv_active_wake_frame_byte_exact() {
    let frame = build_active_wake_adv_frame(&summary()).unwrap();
    check_hex(ACTIVE_FRAME_HEX, &frame, "active wake 0x0E inner frame");
    let raw = build_active_wake_adv_raw_section(&summary()).unwrap();
    check_hex(ACTIVE_RAW_HEX, &raw, "active wake 0x0E raw AD section");
}

#[test]
fn adv_name_frame_byte_exact() {
    let frame = build_name_scan_response_frame("华为测试ShareX").unwrap();
    check_hex(NAME_FRAME_HEX, &frame, "0x0F name frame");
    let raw = build_name_raw_section("华为测试ShareX").unwrap();
    check_hex(NAME_RAW_HEX, &raw, "0x0F name raw AD section");
}

#[test]
fn adv_secure_frame_byte_exact() {
    let frame = build_secure_frame(&synthetic_public()).unwrap();
    check_hex(SECURE_FRAME_HEX, &frame, "0x1E secure frame");
    let raw = build_secure_raw_section(&synthetic_public()).unwrap();
    check_hex(SECURE_RAW_HEX, &raw, "0x1E secure raw AD section");
}

#[test]
fn adv_name_frame_long_ascii_truncates_to_ble_limit() {
    let long = "A".repeat(200);
    let raw = build_name_raw_section(&long).unwrap();
    assert!(raw.len() <= BLE_LEGACY_MAX_PAYLOAD);
    assert_eq!(31, raw.len());
    let frame = build_name_scan_response_frame(&long).unwrap();
    assert_eq!(MAX_NAME_UTF8_BYTES, (frame[1] & 0x1f) as usize);
    assert_eq!(0x0F, frame[0]);
}

#[test]
fn adv_name_frame_utf8_boundary_is_valid_utf8() {
    let han = "汉".repeat(50);
    let raw = build_name_raw_section(&han).unwrap();
    assert!(raw.len() <= BLE_LEGACY_MAX_PAYLOAD);
    let frame = build_name_scan_response_frame(&han).unwrap();
    let name_len = (frame[1] & 0x1f) as usize;
    let name_bytes = &frame[2..2 + name_len];
    assert!(name_len <= MAX_NAME_UTF8_BYTES);
    let decoded = String::from_utf8(name_bytes.to_vec()).unwrap();
    assert!(!decoded.contains('\u{FFFD}'));
    assert_eq!(
        decoded,
        String::from_utf8(decoded.clone().into_bytes()).unwrap()
    );
    assert_eq!(24, name_len);
}

#[test]
fn adv_config_two_instances_wired_correctly() {
    let summary = summary();
    let public_key = synthetic_public();
    let config = build_config(&summary, "ShareLab", &public_key, false).unwrap();
    assert_eq!(2, config.instances.len());
    assert!(!config.active_wake);

    let inst1 = &config.instances[0];
    assert_eq!(1, inst1.instance_id);
    check_hex(PASSIVE_RAW_HEX, &inst1.advertising, "instance 1 advertising");
    assert_eq!(
        build_name_raw_section("ShareLab").unwrap(),
        inst1.scan_response
    );

    let inst2 = &config.instances[1];
    assert_eq!(2, inst2.instance_id);
    check_hex(SECURE_RAW_HEX, &inst2.advertising, "instance 2 advertising");
    assert_eq!(10, inst2.scan_response.len());
    assert!(inst2.scan_response.iter().all(|&b| b == 0));

    assert_eq!(summary, config.summary6);
    let expected_sha = hex(&Sha256::digest(&public_key));
    assert_eq!(expected_sha, config.public_key_sha256_hex);
    assert_eq!("ShareLab", config.device_name);
}

#[test]
fn adv_config_active_wake_switches_instance1_advertising() {
    let config = build_config(&summary(), "ShareLab", &synthetic_public(), true).unwrap();
    assert!(config.active_wake);
    check_hex(ACTIVE_RAW_HEX, &config.instances[0].advertising, "active wake");
}

#[test]
fn adv_config_all_sections_within_ble_limit() {
    let config = build_config(&summary(), &"Z".repeat(100), &synthetic_public(), false).unwrap();
    for instance in &config.instances {
        assert!(instance.advertising.len() <= BLE_LEGACY_MAX_PAYLOAD);
        assert!(instance.scan_response.len() <= BLE_LEGACY_MAX_PAYLOAD);
    }
}

#[test]
fn adv_bad_inputs_are_rejected() {
    expect_arg(build_passive_adv_frame(&[0u8; 5]), "5-byte summary rejected");
    expect_arg(
        build_secure_raw_section(&[0u8; 15]),
        "short public key rejected",
    );
}

// ---------------------------------------------------------------------------
// CcmpControlCryptoTests
// ---------------------------------------------------------------------------

const PLAINTEXT_HEX: &str = "68656c6c6f";

fn plaintext() -> Vec<u8> {
    unhex(PLAINTEXT_HEX)
}

#[test]
fn ccmp_encode_ea_matches_python_golden_vectors() {
    check_hex("80", &encode_ea(0).unwrap(), "EA 0");
    check_hex("81", &encode_ea(1).unwrap(), "EA 1");
    check_hex("ff", &encode_ea(0x7f).unwrap(), "EA 0x7f");
    check_hex("0081", &encode_ea(0x80).unwrap(), "EA 0x80");
    check_hex("7fff", &encode_ea(0x3fff).unwrap(), "EA 0x3fff");
    check_hex("000081", &encode_ea(0x4000).unwrap(), "EA 0x4000");
    check_hex("7f7f7fff", &encode_ea(0x0fffffff).unwrap(), "EA max");
}

#[test]
fn ccmp_encode_frame_and_control_frame_match_python_golden_vectors() {
    let frame = encode_frame(&CcmpFrame::new(3, b"abc".to_vec())).unwrap();
    check_hex("8383616263", &frame, "plain frame");

    let decoded = decode_frame(&frame).unwrap();
    assert_eq!(3, decoded.kind);
    assert_eq!(b"abc".to_vec(), decoded.body);

    let control = encode_control_frame(&CcmpControlFrame::new(
        0,
        CcmpFrame::new(0, Vec::new()),
        b"abc".to_vec(),
    ))
    .unwrap();
    check_hex("7f80808083616263c9a1", &control, "control frame");

    let decoded_control = decode_control_frame(&control).unwrap();
    assert_eq!(0, decoded_control.header);
    assert_eq!(0, decoded_control.metadata.kind);
    assert_eq!(0, decoded_control.metadata.body.len());
    assert_eq!(b"abc".to_vec(), decoded_control.payload);
}

#[test]
fn ccmp_crc16_ibm_matches_python_golden_vector() {
    let crc = crc16_ibm(b"abc");
    check_hex(
        "3897",
        &[(crc & 0xff) as u8, (crc >> 8) as u8],
        "CRC-16/IBM reflected over abc",
    );
}

#[test]
fn ccmp_decode_control_frame_rejects_tampered_crc() {
    let mut bytes = unhex("7f80808083616263c9a1");
    let n = bytes.len();
    bytes[n - 1] ^= 0x01;
    expect_cmp(decode_control_frame(&bytes), "tampered control CRC");
}

#[test]
fn control_mode_one_control_round_trips_with_synthetic_bundle() {
    let wire = encode_mode_one_control(
        &plaintext(),
        &synthetic_keys(),
        &synthetic_sender8(),
        0,
    )
    .unwrap();
    assert_eq!(0, decode_control_frame(&wire).unwrap().header);

    let again = encode_mode_one_control(
        &plaintext(),
        &synthetic_keys(),
        &synthetic_sender8(),
        0,
    )
    .unwrap();
    assert_eq!(wire, again);

    let decrypted = decrypt_control_payload(
        &decode_control_frame(&wire).unwrap(),
        &synthetic_keys(),
        None,
    )
    .unwrap();
    assert_eq!(plaintext(), decrypted);

    let header4 = encode_mode_one_control(
        &plaintext(),
        &synthetic_keys(),
        &synthetic_sender8(),
        4,
    )
    .unwrap();
    assert_eq!(4, decode_control_frame(&header4).unwrap().header);
}

#[test]
fn control_mode_two_control_matches_python_golden_vector() {
    let wire = encode_mode_two_control(
        &plaintext(),
        &synthetic_context32(),
        &synthetic_seed16(),
        33,
    )
    .unwrap();
    check_hex(
        "7fa182928190202122232425262728292a2b2c2d2e2f85bf366f07f9d12b",
        &wire,
        "mode-2 control header 33",
    );

    let header0 = encode_mode_two_control(
        &plaintext(),
        &synthetic_context32(),
        &synthetic_seed16(),
        0,
    )
    .unwrap();
    check_hex(
        "7f8082928190202122232425262728292a2b2c2d2e2f85bf366f07f9d0b6",
        &header0,
        "mode-2 control header 0",
    );

    let decrypted = decrypt_control_payload(
        &decode_control_frame(&wire).unwrap(),
        &synthetic_keys(),
        Some(&synthetic_context32()),
    )
    .unwrap();
    assert_eq!(plaintext(), decrypted);
}

#[test]
fn control_control_frame_decoder_splits_concatenated_frames() {
    let frame = encode_mode_one_control(
        &plaintext(),
        &synthetic_keys(),
        &synthetic_sender8(),
        0,
    )
    .unwrap();
    let mut batch = frame.clone();
    batch.extend_from_slice(&frame);

    let mut decoder = ControlFrameDecoder::new(65536, 128).unwrap();
    let first = decoder.feed(&batch[..5]).unwrap();
    assert_eq!(0, first.len());
    let rest = decoder.feed(&batch[5..]).unwrap();
    assert_eq!(2, rest.len());
    decoder.finish().unwrap();
    assert_eq!(
        plaintext(),
        decrypt_control_payload(&rest[1], &synthetic_keys(), None).unwrap()
    );
}

// ---------------------------------------------------------------------------
// P2pAndSocketTests
// ---------------------------------------------------------------------------

const NOTIFY_GOLDEN_HEX: &str =
    "7fa182928190202122232425262728292a2b2c2d2e2f8e5edf335aa6a97ead76edc956adf56f93";
const GO_INFO_TEXT_GOLDEN_HEX: &str = "3139322e3136382e302e31232353796e746865746963476f49640a30303a31313a32323a33333a34343a35350a50617373313233340a32343132232376657273696f6e3a3523233138303831";
const GO_INFO_REQUEST_GOLDEN_HEX: &str = "7fa182928190202122232425262728292a2b2c2d2e2fce549f3252a4b57fa87ef7c94dace0763ec750f90b147580d26104af4e5970071bfad5dc381997c02abfd52387838bd1ec6c02d42a1d0c94dc785c93e764ab50987bea9fa53f5bb8ebd633bec9f16d68ba";
const SOCKET_REQUEST_PLAINTEXT_GOLDEN_HEX: &str = "7f8480808e838c808188445443503a436d6481e183";
const SOCKET_PHONE_REQUEST_WIRE_GOLDEN_HEX: &str = "7f84808091838f838188445443503a436d6481818182b53d";
const SOCKET_ACK_GOLDEN_HEX: &str = "7f84808091848f8280808188445443503a436d648080bb18";
const SOCKET_READY_GOLDEN_HEX: &str = "7f84808093849180210d81808188445443503a436d648180f493";
const SOCKET_READY_MODE_TWO_GOLDEN_HEX: &str =
    "7f8482928190202122232425262728292a2b2c2d2e2f9353c2834a9b1ace1fce9dad20cdf916002f905b0253";

fn synthetic_ssid() -> Vec<u8> {
    b"SyntheticGoId".to_vec()
}
fn synthetic_passphrase() -> Vec<u8> {
    b"Pass1234".to_vec()
}
fn synthetic_mac6() -> Vec<u8> {
    unhex("001122334455")
}
fn cmd_tag() -> Vec<u8> {
    unhex("445443503a436d64")
}
fn data_tag() -> Vec<u8> {
    unhex("445443503a44617461")
}

fn plaintext_control(header: i32, frames: &[CcmpFrame]) -> Vec<u8> {
    let payload = join_frames(frames).unwrap();
    encode_control_frame(&CcmpControlFrame::new(
        header,
        CcmpFrame::new(0, Vec::new()),
        payload,
    ))
    .unwrap()
}

fn result_body(result_code: i32, second: i32, third: i32, tag: &[u8], tail: &[i32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_ea(result_code).unwrap());
    body.extend_from_slice(&encode_ea(second).unwrap());
    body.extend_from_slice(&encode_ea(third).unwrap());
    body.extend_from_slice(&encode_ea(1).unwrap());
    body.extend_from_slice(&encode_ea(tag.len() as i32).unwrap());
    body.extend_from_slice(tag);
    for &value in tail {
        body.extend_from_slice(&encode_ea(value).unwrap());
    }
    encode_frame(&CcmpFrame::new(4, body)).unwrap()
}

fn plaintext_result_packet(
    header: i32,
    result_code: i32,
    second: i32,
    third: i32,
    tag: &[u8],
    tail: &[i32],
) -> Vec<u8> {
    let plain = result_body(result_code, second, third, tag, tail);
    encode_control_frame(&CcmpControlFrame::new(
        header,
        CcmpFrame::new(0, Vec::new()),
        plain,
    ))
    .unwrap()
}

fn mode_two_result_packet(
    header: i32,
    result_code: i32,
    second: i32,
    third: i32,
    tag: &[u8],
    tail: &[i32],
) -> Vec<u8> {
    let plain = result_body(result_code, second, third, tag, tail);
    encode_mode_two_control(
        &plain,
        &synthetic_context32(),
        &synthetic_seed16(),
        header,
    )
    .unwrap()
}

fn phone_request_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_ea(3).unwrap());
    body.extend_from_slice(&encode_ea(1).unwrap());
    body.extend_from_slice(&encode_ea(cmd_tag().len() as i32).unwrap());
    body.extend_from_slice(&cmd_tag());
    body.extend_from_slice(&unhex("81818182"));
    body
}

#[test]
fn p2p_encode_notify_start_p2p_request_matches_python_golden_vector() {
    let wire = encode_notify_start_p2p_request(
        &summary(),
        &synthetic_context32(),
        &synthetic_seed16(),
    )
    .unwrap();
    check_hex(NOTIFY_GOLDEN_HEX, &wire, "NotifyPeerToStartP2P Mode-2 request");
}

#[test]
fn p2p_encode_go_info_text_matches_python_golden_vector() {
    let text = encode_go_info_text(
        &synthetic_ssid(),
        &synthetic_passphrase(),
        &synthetic_mac6(),
        Some("192.168.0.1"),
        1,
        18081,
    )
    .unwrap();
    check_hex(GO_INFO_TEXT_GOLDEN_HEX, &text, "legacy GO text");
}

#[test]
fn p2p_encode_go_info_request_matches_python_golden_vector() {
    let wire = encode_go_info_request(
        &synthetic_ssid(),
        &synthetic_passphrase(),
        &synthetic_mac6(),
        Some("192.168.0.1"),
        1,
        18081,
        &synthetic_context32(),
        &synthetic_seed16(),
    )
    .unwrap();
    check_hex(GO_INFO_REQUEST_GOLDEN_HEX, &wire, "GoInfo Mode-2 request");
}

#[test]
fn p2p_go_info_round_trips_and_does_not_leak_secrets() {
    let wire = encode_go_info_request(
        &synthetic_ssid(),
        &synthetic_passphrase(),
        &synthetic_mac6(),
        Some("192.168.0.1"),
        1,
        18081,
        &synthetic_context32(),
        &synthetic_seed16(),
    )
    .unwrap();
    let info = decode_go_info(&wire, &synthetic_context32()).unwrap();
    assert_eq!(synthetic_ssid(), info.ssid);
    assert_eq!(synthetic_passphrase(), info.passphrase);
    assert_eq!(synthetic_mac6(), info.mac6);
    assert_eq!("192.168.0.1", info.ipv4);
    assert_eq!(1, info.channel);
    assert_eq!(18081, info.port);
    assert!(!info.to_string().contains("Pass1234"));

    let text = encode_go_info_text(
        &synthetic_ssid(),
        &synthetic_passphrase(),
        &synthetic_mac6(),
        Some("192.168.0.1"),
        1,
        18081,
    )
    .unwrap();
    let plaintext_wire = plaintext_control(33, &[CcmpFrame::new(3, text)]);
    let plaintext_info = decode_go_info(&plaintext_wire, &synthetic_context32()).unwrap();
    assert_eq!(synthetic_ssid(), plaintext_info.ssid);
    assert_eq!(18081, plaintext_info.port);
}

#[test]
fn p2p_go_info_request_rejects_invalid_inputs() {
    let ctx = synthetic_context32();
    let seed = synthetic_seed16();
    expect_arg(
        encode_go_info_request(
            &synthetic_ssid(),
            &b"Pass123".to_vec(),
            &synthetic_mac6(),
            Some("192.168.0.1"),
            1,
            18081,
            &ctx,
            &seed,
        ),
        "seven-byte passphrase",
    );
    expect_arg(
        encode_go_info_request(
            &synthetic_ssid(),
            &b"Pa##2345".to_vec(),
            &synthetic_mac6(),
            Some("192.168.0.1"),
            1,
            18081,
            &ctx,
            &seed,
        ),
        "reserved passphrase delimiter",
    );
    expect_arg(
        encode_go_info_request(
            &synthetic_ssid(),
            &synthetic_passphrase(),
            &unhex("011122334455"),
            Some("192.168.0.1"),
            1,
            18081,
            &ctx,
            &seed,
        ),
        "multicast MAC",
    );
    expect_arg(
        encode_go_info_request(
            &synthetic_ssid(),
            &synthetic_passphrase(),
            &synthetic_mac6(),
            Some("127.0.0.1"),
            1,
            18081,
            &ctx,
            &seed,
        ),
        "loopback IPv4",
    );
    expect_arg(
        encode_go_info_request(
            &synthetic_ssid(),
            &synthetic_passphrase(),
            &synthetic_mac6(),
            Some("192.168.0.01"),
            1,
            18081,
            &ctx,
            &seed,
        ),
        "non-canonical IPv4",
    );
    expect_arg(
        encode_go_info_request(
            &synthetic_ssid(),
            &synthetic_passphrase(),
            &synthetic_mac6(),
            Some("192.168.0.1"),
            256,
            18081,
            &ctx,
            &seed,
        ),
        "channel above one byte",
    );
    expect_arg(
        encode_go_info_request(
            &synthetic_ssid(),
            &synthetic_passphrase(),
            &synthetic_mac6(),
            Some("192.168.0.1"),
            1,
            0,
            &ctx,
            &seed,
        ),
        "zero listener port",
    );
    expect_arg(
        encode_notify_start_p2p_request(&summary(), &ctx[..31], &seed),
        "short context",
    );
}

#[test]
fn p2p_decode_go_info_rejects_malformed_frames() {
    let text = encode_go_info_text(
        &synthetic_ssid(),
        &synthetic_passphrase(),
        &synthetic_mac6(),
        Some("192.168.0.1"),
        1,
        18081,
    )
    .unwrap();
    expect_unsupported(
        decode_go_info(
            &plaintext_control(4, &[CcmpFrame::new(3, text.clone())]),
            &synthetic_context32(),
        ),
        "non-header-33 GoInfo",
    );
    expect_unsupported(
        decode_go_info(
            &plaintext_control(33, &[CcmpFrame::new(3, b"garbage".to_vec())]),
            &synthetic_context32(),
        ),
        "malformed GoInfo text",
    );

    let mut wire = encode_go_info_request(
        &synthetic_ssid(),
        &synthetic_passphrase(),
        &synthetic_mac6(),
        Some("192.168.0.1"),
        1,
        18081,
        &synthetic_context32(),
        &synthetic_seed16(),
    )
    .unwrap();
    let n = wire.len();
    wire[n - 5] ^= 0x01;
    expect_cmp(
        decode_go_info(&wire, &synthetic_context32()),
        "tampered GoInfo ciphertext",
    );
    expect_arg(
        decode_go_info(&wire, &synthetic_context32()[..31]),
        "short Mode-2 context",
    );
}

#[test]
fn socket_build_request_plaintext_golden_and_mode_one_round_trip() {
    let plaintext = SocketRequestExchange::new(synthetic_keys())
        .build_request(&cmd_tag(), "plaintext")
        .unwrap();
    check_hex(
        SOCKET_REQUEST_PLAINTEXT_GOLDEN_HEX,
        &plaintext,
        "plaintext socket request",
    );

    let mut exchange = SocketRequestExchange::with_options(
        synthetic_keys(),
        1,
        Some(Box::new(synthetic_sender8)),
        None,
    )
    .unwrap();
    let mode_one = exchange.build_request(&cmd_tag(), "mode1").unwrap();
    let responder = SocketRequestResponder::new(synthetic_keys());
    let decoded = responder.consume_request(&mode_one).unwrap();
    assert_eq!(0, decoded.field0);
    assert_eq!(1, decoded.protocol);
    assert_eq!(cmd_tag(), decoded.tag);
}

#[test]
fn socket_responder_builds_python_golden_replies() {
    let responder = SocketRequestResponder::with_options(
        synthetic_keys(),
        Some(synthetic_context32()),
        Some(Box::new(synthetic_seed16)),
        false,
    )
    .unwrap();
    let request = responder
        .consume_request(&unhex(SOCKET_PHONE_REQUEST_WIRE_GOLDEN_HEX))
        .unwrap();

    assert_eq!(3, request.field0);
    assert_eq!(1, request.protocol);
    assert_eq!(cmd_tag(), request.tag);
    assert_eq!(unhex("81818182"), request.tail);
    assert!(!request.authenticated());
    assert!(!request.identity_bound());
    assert!(!request.paired());

    check_hex(
        SOCKET_ACK_GOLDEN_HEX,
        &responder.build_ack_reply(&request).unwrap(),
        "plaintext result2 acknowledgment",
    );
    check_hex(
        SOCKET_READY_GOLDEN_HEX,
        &responder.build_ready_reply(&request, 18081, "plaintext").unwrap(),
        "plaintext result0 ready",
    );
    check_hex(
        SOCKET_READY_MODE_TWO_GOLDEN_HEX,
        &responder.build_ready_reply(&request, 18081, "mode2").unwrap(),
        "Mode-2 result0 ready",
    );
}

#[test]
fn socket_exchange_responder_plaintext_round_trip() {
    let mut exchange = SocketRequestExchange::new(synthetic_keys());
    let request_wire = exchange.build_request(&cmd_tag(), "plaintext").unwrap();
    let responder = SocketRequestResponder::with_options(
        synthetic_keys(),
        None,
        None,
        true,
    )
    .unwrap();
    let request = responder.consume_request(&request_wire).unwrap();

    let ack = exchange
        .consume_ack(&responder.build_ack_reply(&request).unwrap())
        .unwrap();
    assert_eq!(2, ack.result_code);
    assert_eq!(1, ack.protocol);
    assert_eq!(cmd_tag(), ack.tag);
    assert!(!ack.authenticated());

    let ready = exchange
        .consume_ready(&responder.build_ready_reply(&request, 18081, "plaintext").unwrap())
        .unwrap();
    assert_eq!(0, ready.result_code);
    assert_eq!(1, ready.protocol);
    assert_eq!(cmd_tag(), ready.tag);
    assert_eq!(18081, ready.port);
    assert!(!ready.authenticated());
    assert!(!ready.identity_bound());
    assert!(!ready.paired());
    assert_eq!("ready", exchange.phase());
}

#[test]
fn socket_exchange_responder_mode_two_direct_ready_round_trip() {
    let mut exchange = SocketRequestExchange::with_options(
        synthetic_keys(),
        1,
        None,
        Some(synthetic_context32()),
    )
    .unwrap();
    let request_wire = exchange.build_request(&cmd_tag(), "plaintext").unwrap();
    let responder = SocketRequestResponder::with_options(
        synthetic_keys(),
        Some(synthetic_context32()),
        Some(Box::new(synthetic_seed16)),
        true,
    )
    .unwrap();
    let request = responder.consume_request(&request_wire).unwrap();

    let ready = exchange
        .consume_ready(&responder.build_ready_reply(&request, 18081, "mode2").unwrap())
        .unwrap();
    assert_eq!(18081, ready.port);
    assert_eq!(cmd_tag(), ready.tag);
    assert_eq!("ready", exchange.phase());

    let mut live_shape_exchange = SocketRequestExchange::with_options(
        synthetic_keys(),
        1,
        None,
        Some(synthetic_context32()),
    )
    .unwrap();
    live_shape_exchange.build_request(&cmd_tag(), "plaintext").unwrap();
    let live_shape = live_shape_exchange
        .consume_ready(&mode_two_result_packet(
            4,
            0,
            18081,
            0,
            &cmd_tag(),
            &[1, 1, 1, 2],
        ))
        .unwrap();
    assert_eq!(18081, live_shape.port);
}

#[test]
fn socket_exchange_rejects_invalid_port_and_mismatched_tag() {
    for port in [0, 65536, 70000] {
        let mut exchange = SocketRequestExchange::new(synthetic_keys());
        exchange.build_request(&cmd_tag(), "plaintext").unwrap();
        expect_unsupported(
            exchange.consume_ready(&plaintext_result_packet(
                4,
                0,
                port,
                0,
                &cmd_tag(),
                &[1, 0],
            )),
            &format!("plaintext result0 port {}", port),
        );
        assert_eq!("failed", exchange.phase());
    }

    let mut mode_two_port = SocketRequestExchange::with_options(
        synthetic_keys(),
        1,
        None,
        Some(synthetic_context32()),
    )
    .unwrap();
    mode_two_port.build_request(&cmd_tag(), "plaintext").unwrap();
    expect_unsupported(
        mode_two_port.consume_ready(&mode_two_result_packet(
            4,
            0,
            65536,
            0,
            &cmd_tag(),
            &[1, 0],
        )),
        "Mode-2 result0 port 65536",
    );

    let mut wrong_tag = SocketRequestExchange::new(synthetic_keys());
    wrong_tag.build_request(&cmd_tag(), "plaintext").unwrap();
    expect_unsupported(
        wrong_tag.consume_ready(&plaintext_result_packet(
            4,
            0,
            18081,
            0,
            &data_tag(),
            &[1, 0],
        )),
        "result0 tag mismatch",
    );
    assert_eq!("failed", wrong_tag.phase());

    let mut wrong_ack_tag = SocketRequestExchange::new(synthetic_keys());
    wrong_ack_tag.build_request(&cmd_tag(), "plaintext").unwrap();
    expect_unsupported(
        wrong_ack_tag.consume_ack(&plaintext_result_packet(4, 2, 0, 0, &data_tag(), &[0, 0])),
        "result2 tag mismatch",
    );
    assert_eq!("failed", wrong_ack_tag.phase());

    let mut early_ready = SocketRequestExchange::new(synthetic_keys());
    early_ready.build_request(&cmd_tag(), "plaintext").unwrap();
    expect_unsupported(
        early_ready.consume_ready(&plaintext_result_packet(
            4,
            0,
            18081,
            0,
            &cmd_tag(),
            &[1, 0],
        )),
        "plaintext result0 before result2",
    );

    let mut repeated_build = SocketRequestExchange::new(synthetic_keys());
    repeated_build.build_request(&cmd_tag(), "plaintext").unwrap();
    expect_unsupported(
        repeated_build.build_request(&cmd_tag(), "plaintext"),
        "one exchange serves one tag",
    );
}

#[test]
fn socket_responder_rejects_invalid_business_shape() {
    let tail = unhex("81818182");
    let responder = SocketRequestResponder::new(synthetic_keys());

    let wrong_tag = SocketRequest {
        field0: 3,
        protocol: 1,
        tag: b"OTHER".to_vec(),
        tail: tail.clone(),
    };
    expect_unsupported(responder.build_ack_reply(&wrong_tag), "unsupported business tag");

    let wrong_tail = SocketRequest {
        field0: 3,
        protocol: 1,
        tag: cmd_tag(),
        tail: vec![1, 2],
    };
    expect_unsupported(responder.build_ack_reply(&wrong_tail), "unsupported opaque tail");

    let wrong_protocol = SocketRequest {
        field0: 3,
        protocol: 2,
        tag: cmd_tag(),
        tail: tail.clone(),
    };
    expect_unsupported(responder.build_ack_reply(&wrong_protocol), "unsupported protocol");

    let valid = SocketRequest {
        field0: 3,
        protocol: 1,
        tag: cmd_tag(),
        tail,
    };
    expect_arg(responder.build_ready_reply(&valid, 0, "plaintext"), "zero listener port");
    expect_arg(
        responder.build_ready_reply(&valid, 65536, "plaintext"),
        "listener port above 65535",
    );
    expect_arg(
        responder.build_ready_reply(&valid, 18081, "mode1"),
        "unsupported ready reply mode",
    );
    expect_unsupported(
        responder.build_ready_reply(&valid, 18081, "mode2"),
        "Mode-2 ready without a context",
    );

    let wrong_header = plaintext_control(0, &[CcmpFrame::new(3, phone_request_body())]);
    expect_unsupported(
        responder.consume_request(&wrong_header),
        "non-header-4 request",
    );
    let wrong_kind = plaintext_control(4, &[CcmpFrame::new(4, phone_request_body())]);
    expect_unsupported(
        responder.consume_request(&wrong_kind),
        "non-kind-3 request",
    );

    let mut bad_mode = SocketRequestExchange::new(synthetic_keys());
    expect_arg(bad_mode.build_request(&cmd_tag(), "mode2"), "unsupported request mode");
}

// ---------------------------------------------------------------------------
// P2pWifiAbilityTests
// ---------------------------------------------------------------------------

fn local_summary6() -> Vec<u8> {
    unhex("001122334455")
}
fn peer_summary6() -> Vec<u8> {
    unhex("66778899aabb")
}

#[test]
fn decode_wifi_ability_parses_captured_phone_layout() {
    let plain = unhex("81b6e56d15868383af8e808f81818082808381848186818c7fbf857f83878089808b808a80918192808d0d00112233445566778899aabb80");
    let context32 = synthetic_context32();
    let seed16 = synthetic_seed16();
    let wire = encode_mode_two_control(&plain, &context32, &seed16, WIFI_ABILITY_HEADER).unwrap();
    let info = decode_wifi_ability(&wire, &context32).unwrap();

    assert_eq!(3, info.channel_type);
    let ch5: Vec<String> = info.channels_5_ghz.iter().map(|v| v.to_string()).collect();
    assert_eq!("36,40,44,48,149,153,157,161,165", ch5.join(","));
    let ch24: Vec<String> = info.channels_24_ghz.iter().map(|v| v.to_string()).collect();
    assert_eq!("1,2,3,4,5,6,7,8,9,10,11,12,13", ch24.join(","));
    assert!(info.is_support_5g());
    assert!(!info.is_pc());
    assert!(!info.is_pc_request());
    assert_eq!(0x80, info.peer_flags);
    assert!(info.properties.contains(&(9, 0)));
    assert!(info.properties.contains(&(10, 0)));
    assert!(info.properties.contains(&(15, 1)));
}

#[test]
fn encode_wifi_ability_request_round_trips_through_decode() {
    let context32 = synthetic_context32();
    let seed16 = synthetic_seed16();
    for peer_flags in [0x80u8, 0xE0u8] {
        let wire = encode_wifi_ability_request(
            &local_summary6(),
            &peer_summary6(),
            2,
            1,
            1,
            peer_flags,
            &context32,
            &seed16,
            0x0ae5,
            3,
        )
        .unwrap();
        let info = decode_wifi_ability(&wire, &context32).unwrap();
        assert_eq!(
            2,
            info.properties.iter().find(|p| p.0 == 9).unwrap().1
        );
        assert_eq!(
            1,
            info.properties.iter().find(|p| p.0 == 10).unwrap().1
        );
        assert_eq!(
            1,
            info.properties.iter().find(|p| p.0 == 15).unwrap().1
        );
        assert_eq!(peer_flags as i32, info.peer_flags as i32);
        assert!(info.is_support_5g());
        assert_eq!(peer_flags == 0xE0, info.is_pc());
        assert_eq!(peer_flags == 0xE0, info.is_pc_request());

        let text = info.to_string();
        assert!(!text.contains("001122334455"));
        assert!(!text.contains("66778899aabb"));
    }
}

#[test]
fn encode_ap_conflict_ack_produces_header4_type2_payload() {
    let context32 = synthetic_context32();
    let seed16 = synthetic_seed16();
    let dummy_keys = synthetic_keys();
    let wire = encode_ap_conflict_ack(&context32, &seed16).unwrap();
    let frame = decode_control_frame(&wire).unwrap();
    assert_eq!(4, frame.header);
    assert_eq!(2, frame.metadata.kind);

    let plain = decrypt_control_payload(&frame, &dummy_keys, Some(&context32)).unwrap();
    let records = decode_records(&plain).unwrap();
    assert_eq!(1, records.len());
    assert_eq!(2, records[0].kind);
    check_hex("8382", &records[0].body, "record body");
}

#[test]
fn describe_control_frame_redacts_go_info_credentials() {
    let context32 = synthetic_context32();
    let seed16 = synthetic_seed16();
    let ssid = b"SynthNet".to_vec();
    let password = b"Pass9876".to_vec();
    let mac = unhex("021122334455");
    let wire = encode_go_info_request(
        &ssid,
        &password,
        &mac,
        Some("192.168.49.1"),
        40,
        12345,
        &context32,
        &seed16,
    )
    .unwrap();
    let description = describe_control_frame(&wire, &context32);
    assert!(description.contains("ipv4=192.168.49.1"), "{}", description);
    assert!(description.contains("channel=40"), "{}", description);
    assert!(description.contains("port=12345"), "{}", description);
    assert!(!description.contains("SynthNet"), "{}", description);
    assert!(!description.contains("Pass9876"), "{}", description);
    assert!(!description.contains("021122334455"), "{}", description);
    let colon_mac = format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55
    );
    assert!(!description.contains(&colon_mac), "{}", description);
}

// ---------------------------------------------------------------------------
// HandshakeTests
// ---------------------------------------------------------------------------

struct TestKeyPair {
    priv_der: Vec<u8>,
    pub_der: Vec<u8>,
    sha: String,
}

fn initiator_keys() -> &'static TestKeyPair {
    static KEYS: OnceLock<TestKeyPair> = OnceLock::new();
    KEYS.get_or_init(make_keypair)
}

fn responder_keys() -> &'static TestKeyPair {
    static KEYS: OnceLock<TestKeyPair> = OnceLock::new();
    KEYS.get_or_init(make_keypair)
}

fn make_keypair() -> TestKeyPair {
    let mut rng = OsRng;
    let private = RsaPrivateKey::new(&mut rng, 3072).expect("generate RSA-3072");
    let priv_der = private.to_pkcs8_der().unwrap().as_bytes().to_vec();
    let public = RsaPublicKey::from(&private);
    let pub_der = public.to_public_key_der().unwrap().as_bytes().to_vec();
    let sha = hex(&Sha256::digest(&pub_der));
    TestKeyPair {
        priv_der,
        pub_der,
        sha,
    }
}

fn random_sender8() -> Vec<u8> {
    let mut buf = vec![0u8; 8];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn initiator_summary() -> Vec<u8> {
    unhex("010203040506")
}
fn responder_summary() -> Vec<u8> {
    unhex("0a0b0c0d0e0f")
}

#[test]
fn handshake_four_step_derives_same_context32() {
    let initiator = initiator_keys();
    let responder = responder_keys();
    let keys = synthetic_keys();
    let mut send = SendHandshake::new(
        &initiator.priv_der,
        &initiator.pub_der,
        keys.clone(),
        &initiator_summary(),
        true,
        None,
    )
    .unwrap();
    let mut receive = ReceiveHandshake::new(
        &responder.priv_der,
        &responder.pub_der,
        keys,
        &responder_summary(),
        true,
        None,
    )
    .unwrap();

    let initial = send.initial_query().unwrap();
    let initial_response = receive.respond(&initial, &random_sender8()).unwrap();
    let consumed_initial = send.consume_initial_response(&initial_response).unwrap();
    assert_eq!(4, consumed_initial.peer_version);
    assert_eq!(responder_summary(), consumed_initial.peer_summary6);

    let offer = send.version_offer(None).unwrap();
    let version_response = receive.respond(&offer, &random_sender8()).unwrap();
    let consumed_version = send.consume_version_response(&version_response).unwrap();
    assert_eq!(4, consumed_version.version);

    let local_public = send.local_public_key_message().unwrap();
    let peer_public_response = receive.respond(&local_public, &random_sender8()).unwrap();
    let peer_public = send.consume_peer_public(&peer_public_response).unwrap();
    assert_eq!(responder.sha, peer_public.sha256);
    assert_eq!(
        Some(initiator.sha.as_str()),
        receive.peer_public_sha256()
    );
    assert_eq!(Some(initiator_summary()), receive.peer_summary6());

    let challenge = send.challenge_message().unwrap();
    let challenge_response = receive.respond(&challenge, &random_sender8()).unwrap();
    let negotiated = send.consume_challenge_response(&challenge_response).unwrap();

    assert_eq!("keys_negotiated", send.phase());
    assert_eq!("keys_negotiated", receive.phase());
    assert_eq!(32, negotiated.context_bytes);
    assert_eq!(32, send.context32().unwrap().len());
    assert_eq!(32, receive.context32().unwrap().len());
    assert_eq!(send.context32(), receive.context32());
    assert!(send.challenge_matches());
    assert!(!send.authenticated());
    assert!(!receive.authenticated());
    assert!(!send.identity_bound());
    assert!(!receive.paired());
}

#[test]
fn handshake_wrong_pin_fails_closed() {
    let initiator = initiator_keys();
    let responder = responder_keys();
    let wrong_pin = "0".repeat(64);

    let mut send = SendHandshake::new(
        &initiator.priv_der,
        &initiator.pub_der,
        synthetic_keys(),
        &initiator_summary(),
        true,
        Some(&wrong_pin),
    )
    .unwrap();
    let mut receive = ReceiveHandshake::new(
        &responder.priv_der,
        &responder.pub_der,
        synthetic_keys(),
        &responder_summary(),
        true,
        None,
    )
    .unwrap();

    let initial_response = receive.respond(&send.initial_query().unwrap(), &random_sender8()).unwrap();
    send.consume_initial_response(&initial_response).unwrap();
    let version_response = receive.respond(&send.version_offer(None).unwrap(), &random_sender8()).unwrap();
    send.consume_version_response(&version_response).unwrap();

    let peer_public_response =
        receive.respond(&send.local_public_key_message().unwrap(), &random_sender8()).unwrap();
    expect_unsupported(
        send.consume_peer_public(&peer_public_response),
        "wrong send-side pin",
    );
    assert_eq!("failed", send.phase());
    assert!(send.context32().is_none());
    expect_unsupported(send.challenge_message(), "failed send rejects later messages");

    let mut pinned_receive = ReceiveHandshake::new(
        &responder.priv_der,
        &responder.pub_der,
        synthetic_keys(),
        &responder_summary(),
        true,
        Some(&wrong_pin),
    )
    .unwrap();
    let mut send2 = SendHandshake::new(
        &initiator.priv_der,
        &initiator.pub_der,
        synthetic_keys(),
        &initiator_summary(),
        true,
        None,
    )
    .unwrap();
    let initial_response2 =
        pinned_receive.respond(&send2.initial_query().unwrap(), &random_sender8()).unwrap();
    send2.consume_initial_response(&initial_response2).unwrap();
    let version_response2 =
        pinned_receive.respond(&send2.version_offer(None).unwrap(), &random_sender8()).unwrap();
    send2.consume_version_response(&version_response2).unwrap();
    expect_unsupported(
        pinned_receive.respond(&send2.local_public_key_message().unwrap(), &random_sender8()),
        "wrong receive-side pin",
    );
    assert_eq!("failed", pinned_receive.phase());
}

#[test]
fn handshake_tampered_challenge_fails_closed() {
    let initiator = initiator_keys();
    let responder = responder_keys();
    let keys = synthetic_keys();
    let mut send = SendHandshake::new(
        &initiator.priv_der,
        &initiator.pub_der,
        keys.clone(),
        &initiator_summary(),
        true,
        None,
    )
    .unwrap();
    let mut receive = ReceiveHandshake::new(
        &responder.priv_der,
        &responder.pub_der,
        keys.clone(),
        &responder_summary(),
        true,
        None,
    )
    .unwrap();

    let initial_response = receive.respond(&send.initial_query().unwrap(), &random_sender8()).unwrap();
    send.consume_initial_response(&initial_response).unwrap();
    let version_response = receive.respond(&send.version_offer(None).unwrap(), &random_sender8()).unwrap();
    send.consume_version_response(&version_response).unwrap();
    let peer_public_response =
        receive.respond(&send.local_public_key_message().unwrap(), &random_sender8()).unwrap();
    send.consume_peer_public(&peer_public_response).unwrap();

    let challenge = send.challenge_message().unwrap();
    receive.respond(&challenge, &random_sender8()).unwrap();

    let fake48 = random_bytes(48);
    let ciphertext = rsa_encrypt(&initiator.pub_der, &fake48).unwrap();
    let plain = encode_frame(&CcmpFrame::new(14, ciphertext)).unwrap();
    let tampered = encode_mode_one_control(&plain, &keys, &random_sender8(), 0).unwrap();

    expect_unsupported(
        send.consume_challenge_response(&tampered),
        "tampered challenge",
    );
    assert_eq!("failed", send.phase());
    assert!(send.context32().is_none());
    assert!(!send.challenge_matches());
}
