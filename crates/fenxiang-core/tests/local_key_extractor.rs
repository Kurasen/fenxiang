mod common;

use common::{decode_hex, hex, TempDir};
use fenxiang_core::auth::{AuthError, AuthKeyLoader, LocalKeyExtractor};
use std::fs;
use std::io::Write;
use std::path::Path;

const AUTH3_HEX: &str = "0102030405060708090a0b0c0d0e0f10";
const SEED1_HEX: &str = "1112131415161718191a1b1c1d1e1f20";
const SEED2_HEX: &str = "2122232425262728292a2b2c2d2e2f30";
const BASE_KEY_HEX: &str = "3132333435363738393a3b3c3d3e3f40";

fn auth3() -> Vec<u8> {
    decode_hex(AUTH3_HEX)
}
fn seed1() -> Vec<u8> {
    decode_hex(SEED1_HEX)
}
fn seed2() -> Vec<u8> {
    decode_hex(SEED2_HEX)
}
fn base_key() -> Vec<u8> {
    decode_hex(BASE_KEY_HEX)
}

fn write_u16_le(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}
fn write_u32_le(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn write_i32_le(buf: &mut [u8], offset: usize, value: i32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_section_header(
    image: &mut [u8],
    offset: usize,
    name: &str,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_pointer: u32,
) {
    image[offset..offset + name.len()].copy_from_slice(name.as_bytes());
    write_u32_le(image, offset + 8, virtual_size);
    write_u32_le(image, offset + 12, virtual_address);
    write_u32_le(image, offset + 16, raw_size);
    write_u32_le(image, offset + 20, raw_pointer);
}

fn emit_movups_rip_rel(image: &mut [u8], raw_pos: usize, inst_rva: u32, target_rva: u32) {
    image[raw_pos] = 0x0F;
    image[raw_pos + 1] = 0x10;
    image[raw_pos + 2] = 0x05;
    let disp = (target_rva as i64 - (inst_rva as i64 + 7)) as i32;
    write_i32_le(image, raw_pos + 3, disp);
}

fn base64_encode_16(bytes: &[u8; 16]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = bytes[i + 1] as u32;
        let b2 = bytes[i + 2] as u32;
        let v = (b0 << 16) | (b1 << 8) | b2;
        encoded.push(TABLE[((v >> 18) & 0x3F) as usize] as char);
        encoded.push(TABLE[((v >> 12) & 0x3F) as usize] as char);
        encoded.push(TABLE[((v >> 6) & 0x3F) as usize] as char);
        encoded.push(TABLE[(v & 0x3F) as usize] as char);
        i += 3;
    }
    let remaining = &bytes[i..];
    if remaining.len() == 1 {
        let v = (remaining[0] as u32) << 16;
        encoded.push(TABLE[((v >> 18) & 0x3F) as usize] as char);
        encoded.push(TABLE[((v >> 12) & 0x3F) as usize] as char);
        encoded.push('=');
        encoded.push('=');
    } else if remaining.len() == 2 {
        let v = ((remaining[0] as u32) << 16) | ((remaining[1] as u32) << 8);
        encoded.push(TABLE[((v >> 18) & 0x3F) as usize] as char);
        encoded.push(TABLE[((v >> 12) & 0x3F) as usize] as char);
        encoded.push(TABLE[((v >> 6) & 0x3F) as usize] as char);
        encoded.push('=');
    }
    encoded
}

fn build_synthetic_pe64(
    seed1: &[u8],
    seed2: &[u8],
    base_key: &[u8],
    include_duplicate_base_key: bool,
) -> Vec<u8> {
    const PE_OFFSET: usize = 0x80;
    const COFF_HEADER_SIZE: usize = 20;
    const OPTIONAL_HEADER_SIZE: usize = 0xF0;
    const SECTION_COUNT: u16 = 3;

    const TEXT_VA: u32 = 0x1000;
    const TEXT_RAW: u32 = 0x400;
    const TEXT_SIZE: u32 = 0x200;
    const RDATA_VA: u32 = 0x2000;
    const RDATA_RAW: u32 = 0x600;
    const RDATA_SIZE: u32 = 0x200;
    const DATA_VA: u32 = 0x3000;
    const DATA_RAW: u32 = 0x800;
    const DATA_SIZE: u32 = 0x200;

    let mut image = vec![0u8; 0xA00];
    image[0] = b'M';
    image[1] = b'Z';
    write_i32_le(&mut image, 0x3C, PE_OFFSET as i32);
    image[PE_OFFSET] = b'P';
    image[PE_OFFSET + 1] = b'E';
    image[PE_OFFSET + 2] = 0;
    image[PE_OFFSET + 3] = 0;

    let coff = PE_OFFSET + 4;
    write_u16_le(&mut image, coff, 0x8664);
    write_u16_le(&mut image, coff + 2, SECTION_COUNT);
    write_u16_le(&mut image, coff + 16, OPTIONAL_HEADER_SIZE as u16);

    let opt = coff + COFF_HEADER_SIZE;
    write_u16_le(&mut image, opt, 0x20B);
    let sec_table = opt + OPTIONAL_HEADER_SIZE;
    write_section_header(&mut image, sec_table, ".text", TEXT_SIZE, TEXT_VA, TEXT_SIZE, TEXT_RAW);
    write_section_header(
        &mut image,
        sec_table + 40,
        ".rdata",
        RDATA_SIZE,
        RDATA_VA,
        RDATA_SIZE,
        RDATA_RAW,
    );
    write_section_header(
        &mut image,
        sec_table + 80,
        ".data",
        DATA_SIZE,
        DATA_VA,
        DATA_SIZE,
        DATA_RAW,
    );

    let mut base_key_array = [0u8; 16];
    base_key_array.copy_from_slice(base_key);
    let base64_bytes = base64_encode_16(&base_key_array);
    let rdata_start = RDATA_RAW as usize + 0x10;
    image[rdata_start..rdata_start + base64_bytes.len()].copy_from_slice(base64_bytes.as_bytes());
    if include_duplicate_base_key {
        let other = [0x55u8; 16];
        let dup = base64_encode_16(&other);
        let dup_start = RDATA_RAW as usize + 0x40;
        image[dup_start..dup_start + dup.len()].copy_from_slice(dup.as_bytes());
    }

    const SEED2_DATA_OFFSET: u32 = 0x10;
    const SEED1_DATA_OFFSET: u32 = 0x50;
    let seed2_hex = hex(seed2).to_uppercase();
    let seed1_hex = hex(seed1).to_uppercase();
    let seed2_pos = (DATA_RAW + SEED2_DATA_OFFSET) as usize;
    image[seed2_pos..seed2_pos + 32].copy_from_slice(seed2_hex.as_bytes());
    let seed1_pos = (DATA_RAW + SEED1_DATA_OFFSET) as usize;
    image[seed1_pos..seed1_pos + 32].copy_from_slice(seed1_hex.as_bytes());

    let seed1_rva = DATA_VA + SEED1_DATA_OFFSET;
    let seed2_rva = DATA_VA + SEED2_DATA_OFFSET;
    emit_movups_rip_rel(&mut image, TEXT_RAW as usize + 0x20, TEXT_VA + 0x20, seed1_rva);
    emit_movups_rip_rel(&mut image, TEXT_RAW as usize + 0x38, TEXT_VA + 0x38, seed2_rva);
    image
}

fn build_auth3_only_ini(auth3: &[u8]) -> String {
    let ascii_hex = hex(auth3).to_lowercase();
    let outer_hex = hex(ascii_hex.as_bytes()).to_lowercase();
    let mut s = String::from("[Nearby]\r\n");
    s.push_str("Auth3=");
    s.push_str(&outer_hex);
    s.push_str("\r\n");
    s
}

#[test]
fn local_key_extractor_synthetic_pe64_extracts_and_orders_seeds_by_text_loads() {
    let pe = build_synthetic_pe64(&seed1(), &seed2(), &base_key(), false);
    let (s1, s2, bk) = LocalKeyExtractor::extract_derivation_from_pe64(&pe).unwrap();
    assert_eq!(seed1(), s1);
    assert_eq!(seed2(), s2);
    assert_eq!(base_key(), bk);
}

#[test]
fn local_key_extractor_import_from_directory_round_trips_with_auth_key_loader() {
    let temp = TempDir::new();
    let client_root = temp.combine(&["client"]);
    let plugins_dir = Path::new(&client_root).join("plugins");
    let key_sub_dir = Path::new(&client_root).join("res").join("key");
    fs::create_dir_all(&plugins_dir).unwrap();
    fs::create_dir_all(&key_sub_dir).unwrap();
    fs::write(key_sub_dir.join("auth.key"), build_auth3_only_ini(&auth3())).unwrap();
    fs::write(
        plugins_dir.join("Nearby.dll"),
        build_synthetic_pe64(&seed1(), &seed2(), &base_key(), false),
    )
    .unwrap();

    let app_data = temp.combine(&["appdata"]);
    let written_path = LocalKeyExtractor::import_from_directory(&client_root, Some(&app_data)).unwrap();
    assert!(Path::new(&written_path).exists());
    assert_eq!(
        Path::new(&app_data).join("auth").join("share.key").to_string_lossy(),
        written_path
    );
    let loaded = AuthKeyLoader::load_key_bundle(&written_path).unwrap();
    assert_eq!(auth3(), loaded.auth3);
    assert_eq!(seed1(), loaded.seed1);
    assert_eq!(seed2(), loaded.seed2);
    assert_eq!(base_key(), loaded.base_key);
}

#[test]
fn local_key_extractor_invalid_inputs_throw_format_exception() {
    assert!(matches!(
        LocalKeyExtractor::extract_derivation_from_pe64(&[0u8; 64]),
        Err(AuthError::Format(_))
    ));
    let duplicate_pe = build_synthetic_pe64(&seed1(), &seed2(), &base_key(), true);
    assert!(matches!(
        LocalKeyExtractor::extract_derivation_from_pe64(&duplicate_pe),
        Err(AuthError::Format(_))
    ));
    let temp = TempDir::new();
    assert!(matches!(
        LocalKeyExtractor::extract_from_directory(&temp.combine(&["missing"])),
        Err(AuthError::Format(_))
    ));
}

#[test]
fn local_key_extractor_import_from_zip_archive_extracts_and_round_trips() {
    let temp = TempDir::new();
    let staging = temp.combine(&["staging"]);
    let plugins_dir = Path::new(&staging).join("plugins");
    fs::create_dir_all(&plugins_dir).unwrap();
    fs::write(Path::new(&staging).join("auth.key"), build_auth3_only_ini(&auth3())).unwrap();
    fs::write(
        plugins_dir.join("Nearby.dll"),
        build_synthetic_pe64(&seed1(), &seed2(), &base_key(), false),
    )
    .unwrap();

    let zip_path = temp.combine(&["installer.zip"]);
    {
        let file = fs::File::create(&zip_path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("auth.key", options).unwrap();
        zip.write_all(build_auth3_only_ini(&auth3()).as_bytes()).unwrap();
        zip.start_file("plugins/Nearby.dll", options).unwrap();
        zip.write_all(&build_synthetic_pe64(&seed1(), &seed2(), &base_key(), false))
            .unwrap();
        zip.finish().unwrap();
    }

    let app_data = temp.combine(&["appdata"]);
    let written_path =
        LocalKeyExtractor::import_from_archive_or_installer(&zip_path, Some(&app_data)).unwrap();
    assert!(Path::new(&written_path).exists());
    let loaded = AuthKeyLoader::load_key_bundle(&written_path).unwrap();
    assert_eq!(auth3(), loaded.auth3);
    assert_eq!(seed1(), loaded.seed1);
    assert_eq!(seed2(), loaded.seed2);
    assert_eq!(base_key(), loaded.base_key);
}
