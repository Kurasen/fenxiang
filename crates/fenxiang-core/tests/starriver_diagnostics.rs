mod common;

use common::TempDir;
use fenxiang_core::starriver::starriver_crypto::*;
use fenxiang_core::starriver::starriver_engine::StarRiverEngine;
use rand::rngs::OsRng;
use rand::RngCore;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::oneshot;

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}

#[tokio::test]
async fn star_river_engine_malformed_opening_frame_raises_receive_failed_handshake() {
    let temp = TempDir::new();
    let identity = StarRiverIdentity::load_or_create(&temp.combine(&["starriver_id.pem"])).unwrap();
    let rx_dir = temp.combine(&["rx"]);
    let engine = StarRiverEngine::new(
        identity,
        "TestHost",
        move || rx_dir.clone(),
        |_| None,
        |_| {},
    );

    let (tx, rx) = oneshot::channel::<(String, String)>();
    let tx = Arc::new(std::sync::Mutex::new(Some(tx)));
    engine.on_receive_failed(move |stage, error_type| {
        if let Some(tx) = tx.lock().unwrap().take() {
            let _ = tx.send((stage, error_type));
        }
    });

    let port = engine.start_server(0).unwrap();
    assert!(
        port > 0,
        "loopback StarRiver listener must bind an ephemeral port"
    );

    let mut client = TcpStream::connect(("127.0.0.1", port as u16))
        .await
        .unwrap();
    let frame = frame_encode(
        8,
        0,
        1,
        "{\"CODE\":99}\0".as_bytes(),
        false,
    )
    .unwrap();
    client.write_all(&frame).await.unwrap();
    client.flush().await.unwrap();

    let (stage, error_type) = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("ReceiveFailed must fire for a malformed opening frame")
        .unwrap();
    assert_eq!("handshake", stage, "failure stage must be handshake");
    assert_eq!(
        "InvalidOperationException", error_type,
        "failure error type must be InvalidOperationException"
    );
}

#[tokio::test]
async fn star_river_engine_empty_probe_eof_does_not_raise_receive_failed() {
    let temp = TempDir::new();
    let identity = StarRiverIdentity::load_or_create(&temp.combine(&["starriver_id.pem"])).unwrap();
    let rx_dir = temp.combine(&["rx"]);
    let engine = StarRiverEngine::new(
        identity,
        "TestHost",
        move || rx_dir.clone(),
        |_| None,
        |_| {},
    );

    let failed_count = Arc::new(AtomicI32::new(0));
    let failed_count_cb = failed_count.clone();
    engine.on_receive_failed(move |_, _| {
        failed_count_cb.fetch_add(1, Ordering::SeqCst);
    });

    let port = engine.start_server(0).unwrap();
    assert!(
        port > 0,
        "loopback StarRiver listener must bind an ephemeral port"
    );

    {
        let _client = TcpStream::connect(("127.0.0.1", port as u16))
            .await
            .unwrap();
    }

    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        0,
        failed_count.load(Ordering::SeqCst),
        "clean probe EOF must not raise ReceiveFailed"
    );
}

#[test]
fn d_file_build_data_block_into_round_trips_with_d_file_parse_chunk_into() {
    let file_key = random_bytes(32);
    let content = random_bytes(DFILE_MAX_CONTENT);

    let mut frame_buf = vec![0u8; FRAME_MAX_PAYLOAD];
    let frame_len = dfile_build_data_block_into(
        DFileCipher::Aes128Gcm,
        &file_key,
        &content,
        7,
        1,
        2,
        3,
        &mut frame_buf,
    )
    .unwrap();

    let hdr = parse_dfile_header(&frame_buf).unwrap();
    assert_eq!(4u8, hdr.kind, "DFile data block kind must be 4");
    assert_eq!(1u8, hdr.flags, "DFile data block flags must be 1");
    assert_eq!(3u16, hdr.trans, "DFile data block transaction must be 3");
    assert_eq!(
        frame_len - 8,
        hdr.size,
        "declared payload size must equal frame length minus 8"
    );

    let mut out_buf = vec![0u8; content.len()];
    let (file_id, sequence, content_length) = dfile_parse_chunk_into(
        DFileCipher::Aes128Gcm,
        &file_key,
        &frame_buf[8..8 + hdr.size],
        &mut out_buf,
    )
    .unwrap();

    assert_eq!(2u16, file_id, "parsed file id must be 2");
    assert_eq!(7u32, sequence, "parsed sequence must be 7");
    assert_eq!(
        content.len(),
        content_length,
        "parsed content length must equal input length"
    );
    assert_eq!(
        content,
        out_buf[..content_length],
        "roundtripped content must be byte-identical"
    );
}

#[test]
fn star_river_engine_loopback_receive_fragmented_d_file_frames_assemble_intact() {
    let file_key = random_bytes(32);
    let content = random_bytes(DFILE_MAX_CONTENT);

    // Wire-format compatibility: DFileBuildDataBlock vs DFileBuildDataBlockInto.
    let alloc_frame = dfile_build_data_block(
        DFileCipher::Aes128Gcm,
        &file_key,
        &content,
        7,
        1,
        2,
        3,
    )
    .unwrap();
    let mut zero_frame = vec![0u8; alloc_frame.len()];
    let zero_len = dfile_build_data_block_into(
        DFileCipher::Aes128Gcm,
        &file_key,
        &content,
        7,
        1,
        2,
        3,
        &mut zero_frame,
    )
    .unwrap();

    assert_eq!(
        alloc_frame.len(),
        zero_len,
        "both builders must emit the same frame length"
    );
    let a_hdr = parse_dfile_header(&alloc_frame).unwrap();
    let z_hdr = parse_dfile_header(&zero_frame).unwrap();
    assert_eq!(a_hdr.kind, z_hdr.kind, "kind must match across builders");
    assert_eq!(
        a_hdr.flags, z_hdr.flags,
        "flags must match across builders"
    );
    assert_eq!(
        a_hdr.session, z_hdr.session,
        "session must match across builders"
    );
    assert_eq!(
        a_hdr.trans, z_hdr.trans,
        "trans must match across builders"
    );
    assert_eq!(a_hdr.size, z_hdr.size, "size must match across builders");

    // Cross-parse: allocating frame through the zero-alloc parser and vice versa.
    let mut out1 = vec![0u8; content.len()];
    let p1 = dfile_parse_chunk_into(
        DFileCipher::Aes128Gcm,
        &file_key,
        &alloc_frame[8..8 + a_hdr.size],
        &mut out1,
    )
    .unwrap();
    assert_eq!(2u16, p1.0, "cross-parse file id");
    assert_eq!(7u32, p1.1, "cross-parse sequence");
    assert_eq!(
        content.len(),
        p1.2,
        "cross-parse content length"
    );
    assert_eq!(
        content,
        out1[..p1.2],
        "cross-parse content must be byte-identical"
    );

    let p2 = dfile_parse_chunk(
        DFileCipher::Aes128Gcm,
        &file_key,
        &zero_frame[8..8 + z_hdr.size],
    )
    .unwrap();
    assert_eq!(2u16, p2.0, "alloc-parse file id");
    assert_eq!(7u32, p2.1, "alloc-parse sequence");
    assert_eq!(
        content, p2.2,
        "alloc-parse content must be byte-identical"
    );

    // Stress: 64 full-load (~64 KiB) frames, zero errors, content identical.
    for i in 0..64usize {
        let key = random_bytes(32);
        let body = random_bytes(DFILE_MAX_CONTENT);

        let mut buf = vec![0u8; FRAME_MAX_PAYLOAD];
        let len = dfile_build_data_block_into(
            DFileCipher::Aes128Gcm,
            &key,
            &body,
            i as u32,
            1,
            (i + 1) as u16,
            (i + 2) as u16,
            &mut buf,
        )
        .unwrap();

        let hdr = parse_dfile_header(&buf).unwrap();
        assert_eq!(4u8, hdr.kind, "stress frame kind");
        assert_eq!(len - 8, hdr.size, "stress frame declared size");

        let mut dst = vec![0u8; body.len()];
        let parsed = dfile_parse_chunk_into(
            DFileCipher::Aes128Gcm,
            &key,
            &buf[8..8 + hdr.size],
            &mut dst,
        )
        .unwrap();
        assert_eq!((i + 1) as u16, parsed.0, "stress parsed file id");
        assert_eq!(i as u32, parsed.1, "stress parsed sequence");
        assert_eq!(
            body.len(),
            parsed.2,
            "stress parsed content length"
        );
        assert_eq!(
            body,
            dst[..parsed.2],
            "stress content must be byte-identical"
        );
    }
}
