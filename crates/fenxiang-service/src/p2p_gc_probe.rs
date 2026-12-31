//! Port of `Fenxiang.App/Services/P2pGcProbe.cs`.
//!
//! Diagnostic-only BLE P2P GC probe that drives the FE35 GATT link with
//! captured control frames. It never writes credentials, MAC addresses or
//! file paths to its output stream.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fenxiang_core::auth::AuthKeyLoader;
use fenxiang_core::config::{AppConfig, MAX_DEVICE_NAME_UTF8_BYTES};
use fenxiang_core::identity::LocalIdentityStore;
use fenxiang_core::protocol::ble_adv;
use fenxiang_core::protocol::ccmp::{decode_control_frame, CcmpControlFrame};
use fenxiang_core::protocol::control_crypto;
use fenxiang_core::protocol::handshake::{ReceiveHandshake, SendHandshake};
use fenxiang_core::protocol::p2p_codec;
use fenxiang_radio::adaptive_ble::AdaptiveBleAdvertiser;
use fenxiang_radio::ble_gatt_client::BleGattShareClient;
use fenxiang_radio::ble_gatt_server::BleGattShareServer;
use fenxiang_radio::ble_scanner::{BleShareScanner, DiscoveredShareDevice};
use fenxiang_radio::bluetooth_adapter;
use fenxiang_radio::RadioFailureReason;
use rand::RngCore;
use tokio::sync::{mpsc, Mutex as AsyncMutex};

use crate::{CancellationToken, ServiceEngineError};

const DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE: i32 = 0x0ae5;
const DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE: i32 = 3;

fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

fn parse_variant(variant: i32) -> Result<(), ServiceEngineError> {
    if (1..=7).contains(&variant) {
        Ok(())
    } else {
        Err(ServiceEngineError::ArgumentOutOfRange(
            "variant is outside the supported range 1..7 (Parameter 'variant')".to_string(),
        ))
    }
}

/// Picks the single probe target from a scan snapshot.
///
/// Mirrors the C# selection: FE35 devices win; when none has FE35 and exactly
/// one device was seen, that device is used. Returns the selected index, or
/// the `(fe35_count, all_count)` counters when the choice is ambiguous.
pub fn select_probe_target_indices(
    fe35_flags: &[bool],
) -> Result<usize, (usize, usize)> {
    let all_count = fe35_flags.len();
    let mut matches: Vec<usize> = fe35_flags
        .iter()
        .enumerate()
        .filter(|(_, has)| **has)
        .map(|(index, _)| index)
        .collect();
    if matches.is_empty() && all_count == 1 {
        matches.push(0);
    }
    if matches.len() != 1 {
        return Err((matches.len(), all_count));
    }
    Ok(matches[0])
}

fn select_probe_target(
    devices: &[DiscoveredShareDevice],
) -> Result<DiscoveredShareDevice, (usize, usize)> {
    let flags: Vec<bool> = devices.iter().map(|d| d.has_fe35).collect();
    let index = select_probe_target_indices(&flags)?;
    Ok(devices[index].clone())
}

/// True when `frame` is a plaintext initial FE35 query carrying records 1/3/5.
pub fn is_initial_query(frame: &CcmpControlFrame) -> bool {
    if frame.header != 0 || frame.metadata.kind != 0 || !frame.metadata.body.is_empty() {
        return false;
    }
    let records = match control_crypto::decode_records(&frame.payload) {
        Ok(records) => records,
        Err(_) => return false,
    };
    let mut has_type1 = false;
    let mut has_type3 = false;
    let mut has_type5 = false;
    for record in records {
        match record.kind {
            1 => has_type1 = true,
            3 => has_type3 = true,
            5 => has_type5 = true,
            _ => {}
        }
    }
    has_type1 && has_type3 && has_type5
}

/// Builds the candidate probe frame for variant 1..7.
pub fn build_candidate(
    variant: i32,
    summary6: &[u8],
    peer_summary6: &[u8],
    context32: &[u8],
) -> Result<Vec<u8>, ServiceEngineError> {
    parse_variant(variant)?;
    let seed16 = random_bytes(16);
    let result = match variant {
        1 => p2p_codec::encode_wifi_ability_request(
            summary6,
            peer_summary6,
            2,
            1,
            1,
            0x80,
            context32,
            &seed16,
            DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE,
            DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE,
        ),
        2 => p2p_codec::encode_wifi_ability_request(
            summary6,
            peer_summary6,
            0,
            0,
            1,
            0x80,
            context32,
            &seed16,
            DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE,
            DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE,
        ),
        3 => p2p_codec::encode_wifi_ability_request(
            summary6,
            peer_summary6,
            2,
            1,
            1,
            0xE0,
            context32,
            &seed16,
            DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE,
            DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE,
        ),
        4 => p2p_codec::encode_ap_conflict_ack(context32, &seed16),
        5 => p2p_codec::encode_wifi_ability_request(
            summary6,
            peer_summary6,
            0,
            0,
            1,
            0x80,
            context32,
            &seed16,
            DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE,
            DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE,
        ),
        6 => p2p_codec::encode_wifi_ability_request(
            summary6,
            peer_summary6,
            2,
            1,
            1,
            0x80,
            context32,
            &seed16,
            DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE,
            DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE,
        ),
        7 => p2p_codec::encode_wifi_ability_request(
            summary6,
            peer_summary6,
            0,
            0,
            1,
            0xE0,
            context32,
            &seed16,
            DEFAULT_GC_WIFI_ABILITY_COMMON_RESOURCE,
            DEFAULT_GC_WIFI_ABILITY_CHANNEL_TYPE,
        ),
        _ => unreachable!(),
    };
    result.map_err(ServiceEngineError::from)
}

fn describe_error(err: &ServiceEngineError) -> String {
    format!("{}: {}", err.type_name(), err.message())
}

fn is_radio_timeout(err: &ServiceEngineError) -> bool {
    matches!(
        err,
        ServiceEngineError::Radio(radio) if radio.reason() == RadioFailureReason::Timeout
    )
}

fn write_line(output: &mut dyn Write, line: &str) {
    let _ = writeln!(output, "{}", line);
}

async fn exchange_ct(
    gatt: &mut BleGattShareClient,
    request: &[u8],
    timeout: Duration,
    ct: &CancellationToken,
) -> Result<Vec<u8>, ServiceEngineError> {
    tokio::select! {
        result = gatt.exchange_async(request, timeout) => result.map_err(ServiceEngineError::from),
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

async fn receive_next_ct(
    gatt: &mut BleGattShareClient,
    timeout: Duration,
    ct: &CancellationToken,
) -> Result<Vec<u8>, ServiceEngineError> {
    tokio::select! {
        result = gatt.receive_next_async(timeout) => result.map_err(ServiceEngineError::from),
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

async fn delay_ct(duration: Duration, ct: &CancellationToken) -> Result<(), ServiceEngineError> {
    tokio::select! {
        _ = tokio::time::sleep(duration) => Ok(()),
        _ = ct.cancelled() => Err(ServiceEngineError::Cancelled),
    }
}

/// Runs the BLE P2P GC probe. Returns the C# exit code (`0` normal, `1` scan
/// failure, `2` missing Auth3 key).
pub async fn run_async(
    config: &AppConfig,
    data_directory: Option<&str>,
    mode: &str,
    variant: i32,
    timeout_seconds: i32,
    output: &mut dyn Write,
    ct: &CancellationToken,
) -> Result<i32, ServiceEngineError> {
    let auth3_path = config
        .auth3_key_path
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_string();
    if auth3_path.is_empty() || !Path::new(&auth3_path).is_file() {
        write_line(output, "probe_err: missing_auth3");
        return Ok(2);
    }

    let identity = LocalIdentityStore::load_or_create(data_directory)?;
    let auth3 = AuthKeyLoader::load_key_bundle(&auth3_path)?;
    let mac6 = bluetooth_adapter::get_local_bluetooth_mac6()
        .await
        .map_err(ServiceEngineError::from)?;
    let summary6 = AuthKeyLoader::transform_summary(&mac6, &auth3)?;
    let device_name = AppConfig::sanitize_device_name(&config.device_name, MAX_DEVICE_NAME_UTF8_BYTES);

    if mode.eq_ignore_ascii_case("send") {
        let mut advertiser: Option<AdaptiveBleAdvertiser> = None;
        let mut gatt: Option<BleGattShareClient> = None;
        let run_result: Result<i32, ServiceEngineError> = async {
            let advert = ble_adv::build_config(
                &summary6,
                &device_name,
                &identity.public_spki(),
                true,
            )?;
            let mut adv = AdaptiveBleAdvertiser::new();
            adv.start(&advert)?;
            advertiser = Some(adv);

            delay_ct(Duration::from_millis(400), ct).await?;

            let devices = {
                let scanner = BleShareScanner::new();
                tokio::select! {
                    result = scanner.scan_async(Duration::from_secs(8), true) => {
                        result.map_err(ServiceEngineError::from)?
                    }
                    _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
                }
            };

            if let Some(adv) = advertiser.as_mut() {
                adv.stop();
            }

            let target = match select_probe_target(&devices) {
                Ok(target) => target,
                Err((fe35_count, all_count)) => {
                    write_line(
                        output,
                        &format!("probe_scan: fe35={}, all={}", fe35_count, all_count),
                    );
                    return Ok(1);
                }
            };
            write_line(output, &format!("probe_target: {}", target.summary_hex));

            let mut client = BleGattShareClient::new();
            tokio::select! {
                result = client.connect_by_summary_async(&target.summary_hex, Duration::from_secs(30)) => {
                    result.map_err(ServiceEngineError::from)?;
                }
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            }
            gatt = Some(client);
            let gatt = gatt.as_mut().expect("gatt client");

            let mut handshake = SendHandshake::new(
                &identity.private_pkcs8(),
                &identity.public_spki(),
                auth3.clone(),
                &summary6,
                true,
                None,
            )?;

            let reply = exchange_ct(gatt, &handshake.initial_query()?, Duration::from_secs(30), ct).await?;
            handshake.consume_initial_response(&reply)?;

            let reply = exchange_ct(gatt, &handshake.version_offer(Some(&[0x04]))?, Duration::from_secs(30), ct).await?;
            handshake.consume_version_response(&reply)?;

            let reply = exchange_ct(gatt, &handshake.local_public_key_message()?, Duration::from_secs(30), ct).await?;
            handshake.consume_peer_public(&reply)?;

            let reply = exchange_ct(gatt, &handshake.challenge_message()?, Duration::from_secs(30), ct).await?;
            handshake.consume_challenge_response(&reply)?;

            let context32 = handshake
                .context32()
                .ok_or_else(|| ServiceEngineError::InvalidOperation("no_context32".to_string()))?;
            write_line(output, "ble_handshake_ok");

            if (5..=7).contains(&variant) {
                let peer_summary6 = decode_hex_u8(if target.summary_hex.len() == 12 {
                    &target.summary_hex
                } else {
                    return Err(ServiceEngineError::InvalidOperation(
                        "invalid target summary".to_string(),
                    ));
                })?;
                let candidate = build_candidate(variant, &summary6, &peer_summary6, &context32)?;
                let result: Result<(), ServiceEngineError> = async {
                    let reply = exchange_ct(gatt, &candidate, Duration::from_secs(15), ct).await?;
                    let first_desc = p2p_codec::describe_control_frame(&reply, &context32);
                    write_line(output, &format!("direct_{}_reply: {}", variant, first_desc));
                    if !first_desc.contains("GoInfo(") {
                        for extra_idx in 1..=3 {
                            match receive_next_ct(gatt, Duration::from_secs(5), ct).await {
                                Ok(extra) => {
                                    let desc = p2p_codec::describe_control_frame(&extra, &context32);
                                    write_line(
                                        output,
                                        &format!("direct_{}_extra_{}: {}", variant, extra_idx, desc),
                                    );
                                    if desc.contains("GoInfo(") {
                                        break;
                                    }
                                }
                                Err(err) if is_radio_timeout(&err) => {
                                    write_line(output, &format!("direct_{}_extra_timeout", variant));
                                    break;
                                }
                                Err(err) => {
                                    write_line(
                                        output,
                                        &format!("direct_{}_err: {}", variant, describe_error(&err)),
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    Ok(())
                }
                .await;
                if let Err(err) = result {
                    if err.is_cancelled() {
                        return Err(err);
                    }
                    write_line(
                        output,
                        &format!("direct_{}_err: {}", variant, describe_error(&err)),
                    );
                }
                return Ok(0);
            }

            let notify_req = p2p_codec::encode_notify_start_p2p_request(
                &summary6,
                &context32,
                &random_bytes(16),
            )?;
            let gc_reply = exchange_ct(gatt, &notify_req, Duration::from_secs(15), ct).await?;
            write_line(
                output,
                &format!(
                    "gc_reply: {}",
                    p2p_codec::describe_control_frame(&gc_reply, &context32)
                ),
            );

            if variant == 0 {
                return Ok(0);
            }

            if (1..=4).contains(&variant) {
                let peer_summary6 = decode_hex_u8(if target.summary_hex.len() == 12 {
                    &target.summary_hex
                } else {
                    return Err(ServiceEngineError::InvalidOperation(
                        "invalid target summary".to_string(),
                    ));
                })?;
                let candidate = build_candidate(variant, &summary6, &peer_summary6, &context32)?;
                let result: Result<(), ServiceEngineError> = async {
                    let variant_reply =
                        exchange_ct(gatt, &candidate, Duration::from_secs(8), ct).await?;
                    write_line(
                        output,
                        &format!(
                            "variant_{}_reply: {}",
                            variant,
                            p2p_codec::describe_control_frame(&variant_reply, &context32)
                        ),
                    );
                    for extra_idx in 1..=3 {
                        match receive_next_ct(gatt, Duration::from_secs(5), ct).await {
                            Ok(extra) => {
                                let desc = p2p_codec::describe_control_frame(&extra, &context32);
                                write_line(
                                    output,
                                    &format!("variant_{}_extra_{}: {}", variant, extra_idx, desc),
                                );
                                if desc.contains("GoInfo(") {
                                    break;
                                }
                            }
                            Err(err) if is_radio_timeout(&err) => {
                                write_line(output, &format!("variant_{}_extra_timeout", variant));
                            }
                            Err(err) => {
                                write_line(
                                    output,
                                    &format!("variant_{}_extra_err: {}", variant, describe_error(&err)),
                                );
                            }
                        }
                    }
                    Ok(())
                }
                .await;
                if let Err(err) = result {
                    if err.is_cancelled() {
                        return Err(err);
                    }
                    write_line(
                        output,
                        &format!("variant_{}_err: {}", variant, describe_error(&err)),
                    );
                }
            }

            Ok(0)
        }
        .await;

        if let Some(mut client) = gatt {
            client.dispose();
        }
        if let Some(mut adv) = advertiser {
            adv.stop();
            adv.dispose();
        }
        return run_result;
    }

    if mode.eq_ignore_ascii_case("recv") {
        let mut advertiser: Option<AdaptiveBleAdvertiser> = None;
        let mut gatt_server: Option<BleGattShareServer> = None;
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        let (done_tx, done_rx) = tokio::sync::watch::channel(false);
        let completed = Arc::new(done_tx);
        let gate = Arc::new(AsyncMutex::new(()));
        let handshake_slot: Arc<AsyncMutex<Option<ReceiveHandshake>>> =
            Arc::new(AsyncMutex::new(None));
        let identity_private = identity.private_pkcs8();
        let identity_public = identity.public_spki();
        let summary_clone = summary6.clone();
        let auth3_clone = auth3.clone();

        let run_result: Result<i32, ServiceEngineError> = async {
            let mut server = BleGattShareServer::new();
            {
                let tx = tx.clone();
                let completed = Arc::clone(&completed);
                let gate = Arc::clone(&gate);
                let handshake_slot = Arc::clone(&handshake_slot);
                let identity_private = identity_private.clone();
                let identity_public = identity_public.clone();
                let summary_clone = summary_clone.clone();
                let auth3_clone = auth3_clone.clone();
                server.set_on_write_received(move |packet| {
                    let tx = tx.clone();
                    let completed = Arc::clone(&completed);
                    let gate = Arc::clone(&gate);
                    let handshake_slot = Arc::clone(&handshake_slot);
                    let identity_private = identity_private.clone();
                    let identity_public = identity_public.clone();
                    let summary_clone = summary_clone.clone();
                    let auth3_clone = auth3_clone.clone();
                    async move {
                        let _entered = gate.lock().await;
                        let frame = match decode_control_frame(&packet) {
                            Ok(frame) => frame,
                            Err(err) => {
                                let _ = tx.send(format!(
                                    "rx_err: {}: {}",
                                    err.type_name(),
                                    err.message()
                                ));
                                return None;
                            }
                        };

                        if is_initial_query(&frame) {
                            let mut slot = handshake_slot.lock().await;
                            *slot = match ReceiveHandshake::new(
                                &identity_private,
                                &identity_public,
                                auth3_clone.clone(),
                                &summary_clone,
                                true,
                                None,
                            ) {
                                Ok(handshake) => Some(handshake),
                                Err(err) => {
                                    let _ = tx.send(format!(
                                        "rx_err: {}: {}",
                                        err.type_name(),
                                        err.message()
                                    ));
                                    None
                                }
                            };
                        }

                        let ctx32 = {
                            let slot = handshake_slot.lock().await;
                            slot.as_ref().and_then(|h| h.context32())
                        };
                        if let (Some(ctx32), true) = (ctx32, frame.header != 0) {
                            if frame.header == p2p_codec::WIFI_ABILITY_HEADER {
                                let _ = tx.send(format!(
                                    "rx_wifi_ability: {}",
                                    p2p_codec::describe_control_frame(&packet, &ctx32)
                                ));
                                if variant == 0 {
                                    let _ = completed.send(true);
                                    return None;
                                }
                                return match build_candidate(
                                    variant,
                                    &summary_clone,
                                    &[0u8; 6],
                                    &ctx32,
                                ) {
                                    Ok(candidate) => Some(candidate),
                                    Err(err) => {
                                        let _ = tx.send(format!(
                                            "rx_err: {}: {}",
                                            err.type_name(),
                                            err.message()
                                        ));
                                        None
                                    }
                                };
                            }
                            let _ = tx.send(format!(
                                "rx_followup: {}",
                                p2p_codec::describe_control_frame(&packet, &ctx32)
                            ));
                            let _ = completed.send(true);
                            return None;
                        }

                        let mut slot = handshake_slot.lock().await;
                        let Some(handshake) = slot.as_mut() else {
                            return None;
                        };
                        let sender8 = random_bytes(8);
                        match handshake.respond(&packet, &sender8) {
                            Ok(response) => {
                                let _ = tx.send(format!("rx_ble_phase: {}", handshake.phase()));
                                Some(response)
                            }
                            Err(err) => {
                                let _ = tx.send(format!(
                                    "rx_err: {}: {}",
                                    err.type_name(),
                                    err.message()
                                ));
                                None
                            }
                        }
                    }
                });
            }

            tokio::select! {
                result = server.start_async() => { result.map_err(ServiceEngineError::from)?; }
                _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
            }
            gatt_server = Some(server);

            let advert = ble_adv::build_config(
                &summary6,
                &device_name,
                &identity.public_spki(),
                false,
            )?;
            let mut adv = AdaptiveBleAdvertiser::new();
            adv.start(&advert)?;
            advertiser = Some(adv);

            let clamped_timeout = timeout_seconds.clamp(5, 120) as u64;
            let mut done_rx = done_rx;
            let deadline = tokio::time::sleep(Duration::from_secs(clamped_timeout));
            tokio::pin!(deadline);
            let mut finished = *done_rx.borrow();
            loop {
                if finished {
                    break;
                }
                tokio::select! {
                    msg = rx.recv() => {
                        if let Some(line) = msg {
                            write_line(output, &line);
                        }
                    }
                    changed = done_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        finished = *done_rx.borrow();
                    }
                    _ = &mut deadline => {
                        write_line(output, "rx_timeout");
                        break;
                    }
                    _ = ct.cancelled() => return Err(ServiceEngineError::Cancelled),
                }
            }
            while let Ok(line) = rx.try_recv() {
                write_line(output, &line);
            }
            Ok(0)
        }
        .await;

        if let Some(mut adv) = advertiser {
            adv.stop();
            adv.dispose();
        }
        if let Some(mut server) = gatt_server {
            server.stop();
            server.dispose();
        }
        return run_result;
    }

    Ok(0)
}

fn decode_hex_u8(text: &str) -> Result<Vec<u8>, ServiceEngineError> {
    if text.len() % 2 != 0 {
        return Err(ServiceEngineError::InvalidOperation(
            "Hex string has an odd length".to_string(),
        ));
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_digit(pair[0])?;
        let lo = hex_digit(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, ServiceEngineError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ServiceEngineError::InvalidOperation(
            "The input is not a valid Hex string".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fenxiang_core::protocol::ccmp::CcmpFrame;

    fn frame_with_records(records: Vec<CcmpFrame>) -> CcmpControlFrame {
        let payload = control_crypto::join_frames(&records).unwrap();
        CcmpControlFrame::new(0, CcmpFrame::new(0, Vec::<u8>::new()), payload)
    }

    #[test]
    fn initial_query_requires_plain_header_and_records_1_3_5() {
        let valid = frame_with_records(vec![
            CcmpFrame::new(1, vec![0x05]),
            CcmpFrame::new(3, b"0123456789AB".to_vec()),
            CcmpFrame::new(5, vec![0x02]),
        ]);
        assert!(is_initial_query(&valid));

        let mut wrong_header = valid.clone();
        wrong_header.header = 4;
        assert!(!is_initial_query(&wrong_header));

        let incomplete = frame_with_records(vec![
            CcmpFrame::new(1, vec![0x05]),
            CcmpFrame::new(3, b"0123456789AB".to_vec()),
        ]);
        assert!(!is_initial_query(&incomplete));

        let wrong_metadata = CcmpControlFrame::new(
            0,
            CcmpFrame::new(0, vec![0x01]),
            valid.payload.clone(),
        );
        assert!(!is_initial_query(&wrong_metadata));

        let malformed = CcmpControlFrame::new(0, CcmpFrame::new(0, Vec::new()), vec![0xff]);
        assert!(!is_initial_query(&malformed));
    }

    #[test]
    fn probe_target_selection_prefers_fe35_and_requires_unambiguous_match() {
        assert_eq!(select_probe_target_indices(&[]), Err((0, 0)));
        assert_eq!(select_probe_target_indices(&[true]), Ok(0));
        assert_eq!(select_probe_target_indices(&[false]), Ok(0));
        assert_eq!(select_probe_target_indices(&[false, false]), Err((0, 2)));
        assert_eq!(select_probe_target_indices(&[false, true]), Ok(1));
        assert_eq!(select_probe_target_indices(&[true, true]), Err((2, 2)));
        assert_eq!(
            select_probe_target_indices(&[false, true, false]),
            Ok(1)
        );
    }

    #[test]
    fn candidate_variants_encode_and_reject_out_of_range() {
        let summary = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06];
        let peer = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66];
        let ctx = [0x5au8; 32];
        for variant in 1..=7 {
            let frame = build_candidate(variant, &summary, &peer, &ctx).unwrap();
            let decoded = decode_control_frame(&frame).unwrap();
            assert_eq!(decoded.header, p2p_codec::WIFI_ABILITY_HEADER);
            assert_eq!(decoded.metadata.kind, 2);
        }
        assert!(matches!(
            build_candidate(0, &summary, &peer, &ctx),
            Err(ServiceEngineError::ArgumentOutOfRange(_))
        ));
        assert!(matches!(
            build_candidate(8, &summary, &peer, &ctx),
            Err(ServiceEngineError::ArgumentOutOfRange(_))
        ));
    }

    #[test]
    fn missing_auth3_returns_exit_code_two_without_radio_access() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let config = AppConfig {
                auth3_key_path: Some("definitely-missing-auth3-file".to_string()),
                ..Default::default()
            };
            let mut out = Vec::new();
            let ct = CancellationToken::new();
            let code = run_async(&config, None, "send", 0, 10, &mut out, &ct)
                .await
                .unwrap();
            assert_eq!(code, 2);
            assert_eq!(String::from_utf8_lossy(&out), "probe_err: missing_auth3\n");
        });
    }
}
