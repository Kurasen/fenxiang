// Native HarmonyOS 5/6/7 & iPad StarRiver (5684) Cryptographic & Wire Primitives
// Protocol reference: SoulLinkIly/HiShare (PolyForm Noncommercial License 1.0.0)
// Required Notice: Copyright (c) 2026 LCH (https://github.com/SoulLinkIly/HiShare)

//! Port of `Fenxiang.Core/StarRiver/StarRiverCrypto.cs`.

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StarRiverError {
    exception: &'static str,
    message: String,
}

impl StarRiverError {
    pub fn new(exception: &'static str, message: impl Into<String>) -> Self {
        Self {
            exception,
            message: message.into(),
        }
    }
    pub fn invalid_data(message: impl Into<String>) -> Self {
        Self::new("InvalidDataException", message)
    }
    pub fn cryptographic(message: impl Into<String>) -> Self {
        Self::new("CryptographicException", message)
    }
    pub fn argument(message: impl Into<String>) -> Self {
        Self::new("ArgumentException", message)
    }
    pub fn argument_out_of_range(message: impl Into<String>) -> Self {
        Self::new("ArgumentOutOfRangeException", message)
    }
    pub fn invalid_operation(message: impl Into<String>) -> Self {
        Self::new("InvalidOperationException", message)
    }
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new("TimeoutException", message)
    }
    pub fn io(message: impl Into<String>) -> Self {
        Self::new("IOException", message)
    }
    pub fn operation_canceled(message: impl Into<String>) -> Self {
        Self::new("OperationCanceledException", message)
    }
    pub fn not_supported() -> Self {
        Self::new("NotSupportedException", "Specified method is not supported.")
    }
    pub fn json(message: impl Into<String>) -> Self {
        Self::new("JsonException", message)
    }
    pub fn format(message: impl Into<String>) -> Self {
        Self::new("FormatException", message)
    }
    pub fn exception_name(&self) -> &'static str {
        self.exception
    }
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for StarRiverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StarRiverError {}

impl From<std::io::Error> for StarRiverError {
    fn from(e: std::io::Error) -> Self {
        StarRiverError::io(e.to_string())
    }
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    OsRng.fill_bytes(&mut v);
    v
}

fn hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

const META_PREFIX_MASK: [u8; 20] = [
    0x3b, 0x34, 0x1e, 0x28, 0x35, 0x2a, 0x7a, 0x17, 0x1f, 0x0e, 0x1b, 0x05, 0x14, 0x15, 0x1e,
    0x1f, 0x05, 0x13, 0x1e, 0x5a,
];

#[derive(Clone)]
pub struct StarRiverIdentity {
    rsa: Arc<RsaPrivateKey>,
    public_der: Vec<u8>,
    identity_v2: String,
    device_hash_hex: String,
    device_hash_bytes: Vec<u8>,
    node_id: String,
    device_hash_sha256_hex: String,
}

impl StarRiverIdentity {
    fn from_rsa(rsa: RsaPrivateKey) -> Result<Self, StarRiverError> {
        let public = RsaPublicKey::from(&rsa);
        let public_der = public
            .to_public_key_der()
            .map_err(|e| StarRiverError::cryptographic(e.to_string()))?
            .as_bytes()
            .to_vec();
        let fp = hmac_sha256(&public_der[..16], &public_der);
        let identity_v2 = hex_upper(&fp[..6]);
        let device_hash_hex = hex_upper(&fp[..8]);
        let device_hash_bytes = device_hash_hex.clone().into_bytes();

        let mut node_msg = Vec::with_capacity(META_PREFIX_MASK.len() + public_der.len());
        for &m in &META_PREFIX_MASK {
            node_msg.push(m ^ 0x5a);
        }
        node_msg.extend_from_slice(&public_der);
        let node_hash = hmac_sha256(&public_der[..16], &node_msg);
        let node_id = hex_lower(&node_hash);
        let device_hash_sha256_hex = hex_lower(&sha256(&device_hash_bytes));

        Ok(Self {
            rsa: Arc::new(rsa),
            public_der,
            identity_v2,
            device_hash_hex,
            device_hash_bytes,
            node_id,
            device_hash_sha256_hex,
        })
    }

    pub fn rsa(&self) -> &RsaPrivateKey {
        &self.rsa
    }

    pub fn public_key(&self) -> Result<RsaPublicKey, StarRiverError> {
        RsaPublicKey::from_public_key_der(&self.public_der)
            .map_err(|e| StarRiverError::cryptographic(e.to_string()))
    }

    pub fn public_der(&self) -> &[u8] {
        &self.public_der
    }
    pub fn identity_v2(&self) -> &str {
        &self.identity_v2
    }
    pub fn device_hash_hex(&self) -> &str {
        &self.device_hash_hex
    }
    pub fn device_hash_bytes(&self) -> &[u8] {
        &self.device_hash_bytes
    }
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
    pub fn device_hash_sha256_hex(&self) -> &str {
        &self.device_hash_sha256_hex
    }

    pub fn load_or_create(pem_path: &str) -> Result<Self, StarRiverError> {
        let path = Path::new(pem_path);
        let mut loaded: Option<RsaPrivateKey> = None;
        if path.exists() {
            let attempt = (|| -> Result<RsaPrivateKey, StarRiverError> {
                let pem = fs::read_to_string(path).map_err(|e| StarRiverError::io(e.to_string()))?;
                let key = RsaPrivateKey::from_pkcs8_pem(&pem)
                    .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&pem))
                    .map_err(|e| StarRiverError::cryptographic(e.to_string()))?;
                Ok(key)
            })();
            match attempt {
                Ok(key) if key.n().bits() == 2048 => {
                    loaded = Some(key);
                }
                Ok(_) => {}
                Err(_) => {
                    let bad = format!("{}.bad", pem_path);
                    if path.exists() {
                        let _ = fs::remove_file(&bad);
                        let _ = fs::rename(path, &bad);
                    }
                }
            }
        }

        if let Some(key) = loaded {
            return Self::from_rsa(key);
        }

        let fresh = RsaPrivateKey::new(&mut OsRng, 2048)
            .map_err(|e| StarRiverError::cryptographic(e.to_string()))?;
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                let _ = fs::create_dir_all(dir);
            }
        }
        if let Ok(pem) = fresh.to_pkcs8_pem(LineEnding::LF) {
            let pem_text: String = pem.to_string();
            let tmp = format!("{}.tmp", pem_path);
            let _ = fs::write(&tmp, pem_text.as_bytes());
            let _ = fs::remove_file(pem_path);
            let _ = fs::rename(&tmp, pem_path);
        }
        Self::from_rsa(fresh)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DFileCipher {
    Clear = 0,
    Aes128Gcm = 1,
    ChaCha20Poly1305 = 2,
}

impl fmt::Display for DFileCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DFileCipher::Clear => f.write_str("Clear"),
            DFileCipher::Aes128Gcm => f.write_str("Aes128Gcm"),
            DFileCipher::ChaCha20Poly1305 => f.write_str("ChaCha20Poly1305"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StarRiverPeerKind {
    Harmony = 0,
    Apple = 1,
}

impl fmt::Display for StarRiverPeerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StarRiverPeerKind::Harmony => f.write_str("Harmony"),
            StarRiverPeerKind::Apple => f.write_str("Apple"),
        }
    }
}

pub const FRAME_MAGIC_WORD: u32 = 0xBABE_FACE;
pub const FRAME_HEADER_SIZE: usize = 24;
pub const FRAME_MAX_PAYLOAD: usize = 65536;
pub const FRAME_MAX_ENVELOPE: usize = 16 * 1024 * 1024;
pub const ENVELOPE_MODULE: u32 = 9;
pub const CHANNEL_MODULE: u32 = 21;
pub const VARINT_MAX: u64 = (1u64 << 28) - 1;

pub const CIPHER_CLEAR: u32 = 0x1;
pub const CIPHER_CHACHA: u32 = 0x2;
pub const CIPHER_AES: u32 = 0x4;
pub const OUR_CIPHER_CAPS: u32 = CIPHER_CLEAR | CIPHER_CHACHA | CIPHER_AES;

pub const DFRAME_OVERHEAD: usize = 50;
pub const DFILE_MAX_CONTENT: usize = u16::MAX as usize - DFRAME_OVERHEAD; // 65485

const DFILE_AAD: [u8; 64] = [b'A'; 64];

pub fn dfile_aad() -> &'static [u8] {
    &DFILE_AAD
}

// =========================================================================
// Varint & TLV (StarRiver convention: bit 7 = 0x80 marks the FINAL byte!)
// =========================================================================

pub fn varint_encode(value: u64) -> Result<Vec<u8>, StarRiverError> {
    if value > VARINT_MAX {
        return Err(StarRiverError::argument_out_of_range(
            "Specified argument was out of the range of valid values. (Parameter 'value')",
        ));
    }
    let mut list = Vec::with_capacity(4);
    let mut v = value;
    while v >= 128 {
        list.push((v & 0x7F) as u8);
        v >>= 7;
    }
    list.push((v | 0x80) as u8);
    Ok(list)
}

pub fn varint_decode(data: &[u8], offset: &mut usize) -> Result<u64, StarRiverError> {
    let mut acc: u64 = 0;
    let mut shift = 0;
    while shift < 28 {
        if *offset >= data.len() {
            return Err(StarRiverError::invalid_data("Truncated varint"));
        }
        let b = data[*offset];
        *offset += 1;
        acc |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) != 0 {
            return Ok(acc);
        }
        shift += 7;
    }
    Err(StarRiverError::invalid_data("Malformed varint"))
}

pub fn tlv_encode(tag: u64, value: &[u8]) -> Result<Vec<u8>, StarRiverError> {
    let t = varint_encode(tag)?;
    let l = varint_encode(value.len() as u64)?;
    let mut out = Vec::with_capacity(t.len() + l.len() + value.len());
    out.extend_from_slice(&t);
    out.extend_from_slice(&l);
    out.extend_from_slice(value);
    Ok(out)
}

pub fn tlv_list(
    data: &[u8],
    max_items: usize,
) -> Result<Vec<(u64, Vec<u8>)>, StarRiverError> {
    let mut items = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if items.len() >= max_items {
            return Err(StarRiverError::invalid_data("Too many TLV entries"));
        }
        let tag = varint_decode(data, &mut off)?;
        let len_u = varint_decode(data, &mut off)?;
        if len_u > i32::MAX as u64 {
            return Err(StarRiverError::invalid_data("Truncated TLV value"));
        }
        let len = len_u as usize;
        if off + len > data.len() {
            return Err(StarRiverError::invalid_data("Truncated TLV value"));
        }
        items.push((tag, data[off..off + len].to_vec()));
        off += len;
    }
    Ok(items)
}

pub fn tlv_get(data: &[u8], tag: u64) -> Result<Option<Vec<u8>>, StarRiverError> {
    for (t, v) in tlv_list(data, 64)? {
        if t == tag {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

pub fn require_tlv(data: &[u8], expected_tag: u64) -> Result<Vec<u8>, StarRiverError> {
    let mut off = 0usize;
    let tag = varint_decode(data, &mut off)?;
    let len_u = varint_decode(data, &mut off)?;
    if len_u > i32::MAX as u64 {
        return Err(StarRiverError::invalid_data("Truncated TLV value"));
    }
    let len = len_u as usize;
    if tag != expected_tag || off + len != data.len() {
        return Err(StarRiverError::invalid_data(format!(
            "Expected TLV tag {}, got {} (len={}, rem={})",
            expected_tag,
            tag,
            len,
            data.len().saturating_sub(off)
        )));
    }
    Ok(data[off..off + len].to_vec())
}

// =========================================================================
// 24-Byte Outer Frame (0xBABEFACE LE)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub magic: u32,
    pub module: u32,
    pub sequence: u64,
    pub flags: u32,
    pub len: u32,
}

pub fn frame_encode(
    module: u32,
    sequence: u64,
    flags: u32,
    payload: &[u8],
    lenient: bool,
) -> Result<Vec<u8>, StarRiverError> {
    let limit = if lenient {
        FRAME_MAX_ENVELOPE
    } else {
        FRAME_MAX_PAYLOAD
    };
    if payload.len() > limit {
        return Err(StarRiverError::argument_out_of_range(
            "Specified argument was out of the range of valid values. (Parameter 'payload')",
        ));
    }
    let mut out = vec![0u8; FRAME_HEADER_SIZE + payload.len()];
    out[0..4].copy_from_slice(&FRAME_MAGIC_WORD.to_le_bytes());
    out[4..8].copy_from_slice(&module.to_le_bytes());
    out[8..16].copy_from_slice(&sequence.to_le_bytes());
    out[16..20].copy_from_slice(&flags.to_le_bytes());
    out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[24..].copy_from_slice(payload);
    Ok(out)
}

pub fn frame_decode(data: &[u8]) -> Result<FrameHeader, StarRiverError> {
    if data.len() < FRAME_HEADER_SIZE {
        return Err(StarRiverError::invalid_data("Truncated frame header"));
    }
    let magic = u32::from_le_bytes(data[0..4].try_into().unwrap());
    if magic != FRAME_MAGIC_WORD {
        return Err(StarRiverError::invalid_data(format!(
            "Bad frame magic 0x{:08X}",
            magic
        )));
    }
    let module = u32::from_le_bytes(data[4..8].try_into().unwrap());
    let sequence = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let flags = u32::from_le_bytes(data[16..20].try_into().unwrap());
    let len = u32::from_le_bytes(data[20..24].try_into().unwrap());
    if len > FRAME_MAX_PAYLOAD as u32 && module != ENVELOPE_MODULE {
        return Err(StarRiverError::invalid_data(format!(
            "Oversized frame {} on module {}",
            len, module
        )));
    }
    if len > FRAME_MAX_ENVELOPE as u32 {
        return Err(StarRiverError::invalid_data(format!(
            "Frame {} exceeds envelope ceiling",
            len
        )));
    }
    Ok(FrameHeader {
        magic,
        module,
        sequence,
        flags,
        len,
    })
}

// =========================================================================
// AES-GCM (12-byte native hardware + 16-byte NIST SP 800-38D GHASH J0)
// =========================================================================

enum BlockCipher {
    K128(Aes128),
    K256(Aes256),
}

impl BlockCipher {
    fn new(key: &[u8]) -> Result<Self, StarRiverError> {
        if key.len() == 32 {
            Ok(BlockCipher::K256(
                Aes256::new_from_slice(key).map_err(|e| StarRiverError::argument(e.to_string()))?,
            ))
        } else if key.len() == 16 {
            Ok(BlockCipher::K128(
                Aes128::new_from_slice(key).map_err(|e| StarRiverError::argument(e.to_string()))?,
            ))
        } else {
            Err(StarRiverError::argument(
                "The specified key is not a valid size for this algorithm. (Parameter 'key')",
            ))
        }
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut ga = GenericArray::clone_from_slice(block);
        match self {
            BlockCipher::K128(c) => c.encrypt_block(&mut ga),
            BlockCipher::K256(c) => c.encrypt_block(&mut ga),
        }
        let mut out = [0u8; 16];
        out.copy_from_slice(&ga);
        out
    }
}

fn inc32(block: &mut [u8; 16]) {
    let v = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    block[12..16].copy_from_slice(&v.wrapping_add(1).to_be_bytes());
}

fn gctr(cipher: &BlockCipher, ctr: &mut [u8; 16], input: &[u8], output: &mut [u8]) {
    let mut pos = 0usize;
    while pos < input.len() {
        let keystream = cipher.encrypt_block(ctr);
        inc32(ctr);
        let take = std::cmp::min(16, input.len() - pos);
        for i in 0..take {
            output[pos + i] = input[pos + i] ^ keystream[i];
        }
        pos += take;
    }
}

fn ghash_data(h: &[u8; 16], acc: &mut [u8; 16], data: &[u8]) {
    let mut pos = 0usize;
    while pos + 16 <= data.len() {
        let block: [u8; 16] = data[pos..pos + 16].try_into().unwrap();
        ghash_block(h, acc, &block);
        pos += 16;
    }
    if pos < data.len() {
        let mut padded = [0u8; 16];
        padded[..data.len() - pos].copy_from_slice(&data[pos..]);
        ghash_block(h, acc, &padded);
    }
}

fn ghash_block(h: &[u8; 16], acc: &mut [u8; 16], block: &[u8; 16]) {
    for i in 0..16 {
        acc[i] ^= block[i];
    }
    gf128_mul(acc, h);
}

fn gf128_mul(x: &mut [u8; 16], y: &[u8; 16]) {
    let mut vh = u64::from_be_bytes(y[0..8].try_into().unwrap());
    let mut vl = u64::from_be_bytes(y[8..16].try_into().unwrap());
    let mut zh: u64 = 0;
    let mut zl: u64 = 0;

    for i in 0..16 {
        let xb = x[i];
        for bit in (0..=7).rev() {
            if ((xb >> bit) & 1) != 0 {
                zh ^= vh;
                zl ^= vl;
            }
            let lsb = (vl & 1u64) != 0;
            vl = (vl >> 1) | (vh << 63);
            vh >>= 1;
            if lsb {
                vh ^= 0xE100_0000_0000_0000u64;
            }
        }
    }
    x[0..8].copy_from_slice(&zh.to_be_bytes());
    x[8..16].copy_from_slice(&zl.to_be_bytes());
}

fn gcm_j0(h: &[u8; 16], nonce: &[u8]) -> [u8; 16] {
    if nonce.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        j0
    } else {
        let mut j0 = [0u8; 16];
        let mut nb = [0u8; 16];
        if nonce.len() >= 16 {
            nb.copy_from_slice(&nonce[..16]);
        } else {
            nb[..nonce.len()].copy_from_slice(nonce);
        }
        ghash_block(h, &mut j0, &nb);
        let mut len_block = [0u8; 16];
        len_block[8..16].copy_from_slice(&(nonce.len() as u64 * 8).to_be_bytes());
        ghash_block(h, &mut j0, &len_block);
        j0
    }
}

fn gcm_compute_tag(
    cipher: &BlockCipher,
    h: &[u8; 16],
    j0: &[u8; 16],
    aad: &[u8],
    ct: &[u8],
) -> [u8; 16] {
    let mut s = [0u8; 16];
    ghash_data(h, &mut s, aad);
    ghash_data(h, &mut s, ct);
    let mut len_block = [0u8; 16];
    len_block[0..8].copy_from_slice(&((aad.len() as u64).wrapping_mul(8)).to_be_bytes());
    len_block[8..16].copy_from_slice(&((ct.len() as u64).wrapping_mul(8)).to_be_bytes());
    ghash_block(h, &mut s, &len_block);
    let e_j0 = cipher.encrypt_block(j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ e_j0[i];
    }
    tag
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn gcm_seal(key: &[u8], nonce: &[u8], plain: &[u8], aad: &[u8]) -> Result<Vec<u8>, StarRiverError> {
    let cipher = BlockCipher::new(key)?;
    let zero = [0u8; 16];
    let h = cipher.encrypt_block(&zero);
    let j0 = gcm_j0(&h, nonce);
    let mut out = vec![0u8; plain.len() + 16];
    let mut ctr = j0;
    inc32(&mut ctr);
    gctr(&cipher, &mut ctr, plain, &mut out[..plain.len()]);
    let tag = gcm_compute_tag(&cipher, &h, &j0, aad, &out[..plain.len()]);
    out[plain.len()..].copy_from_slice(&tag);
    Ok(out)
}

fn gcm_open(
    key: &[u8],
    nonce: &[u8],
    sealed_data: &[u8],
    aad: &[u8],
    truncated_msg: &'static str,
    tag_msg: &'static str,
) -> Result<Vec<u8>, StarRiverError> {
    if sealed_data.len() < 16 {
        return Err(StarRiverError::cryptographic(truncated_msg));
    }
    let cipher = BlockCipher::new(key)?;
    let zero = [0u8; 16];
    let h = cipher.encrypt_block(&zero);
    let j0 = gcm_j0(&h, nonce);
    let ct_len = sealed_data.len() - 16;
    let ct = &sealed_data[..ct_len];
    let tag = &sealed_data[ct_len..];
    let expected = gcm_compute_tag(&cipher, &h, &j0, aad, ct);
    if !ct_eq(&expected, tag) {
        return Err(StarRiverError::cryptographic(tag_msg));
    }
    let mut pt = vec![0u8; ct_len];
    let mut ctr = j0;
    inc32(&mut ctr);
    gctr(&cipher, &mut ctr, ct, &mut pt);
    Ok(pt)
}

pub fn aes256_gcm_encrypt12(
    key32: &[u8],
    nonce12: &[u8],
    plain: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key32.len() != 32 || nonce12.len() != 12 {
        return Err(StarRiverError::argument(
            "Specified key or nonce is not valid for AES-256-GCM.",
        ));
    }
    gcm_seal(key32, nonce12, plain, aad)
}

pub fn aes256_gcm_decrypt12(
    key32: &[u8],
    nonce12: &[u8],
    sealed_data: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key32.len() != 32 || nonce12.len() != 12 {
        return Err(StarRiverError::argument(
            "Specified key or nonce is not valid for AES-256-GCM.",
        ));
    }
    gcm_open(
        key32,
        nonce12,
        sealed_data,
        aad,
        "Truncated GCM ciphertext",
        "The computed authentication tag did not match the input authentication tag.",
    )
}

pub fn aes128_gcm_encrypt_aad(
    key_at_least16: &[u8],
    nonce12: &[u8],
    plain: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key_at_least16.len() < 16 || nonce12.len() != 12 {
        return Err(StarRiverError::argument(
            "Specified key or nonce is not valid for AES-128-GCM.",
        ));
    }
    gcm_seal(&key_at_least16[..16], nonce12, plain, aad)
}

pub fn aes128_gcm_decrypt_aad(
    key_at_least16: &[u8],
    nonce12: &[u8],
    sealed_data: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key_at_least16.len() < 16 || nonce12.len() != 12 {
        return Err(StarRiverError::argument(
            "Specified key or nonce is not valid for AES-128-GCM.",
        ));
    }
    gcm_open(
        &key_at_least16[..16],
        nonce12,
        sealed_data,
        aad,
        "Truncated AES-128-GCM ciphertext",
        "The computed authentication tag did not match the input authentication tag.",
    )
}

pub fn aes256_gcm_encrypt16(
    key32: &[u8],
    nonce16: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key32.len() != 32 || nonce16.len() != 16 {
        return Err(StarRiverError::argument(
            "Invalid AES-256-GCM(16) key/nonce length",
        ));
    }
    gcm_seal(key32, nonce16, plain, &[])
}

pub fn aes256_gcm_decrypt16(
    key32: &[u8],
    nonce16: &[u8],
    sealed_data: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key32.len() != 32 || nonce16.len() != 16 {
        return Err(StarRiverError::argument(
            "Invalid AES-256-GCM(16) key/nonce length",
        ));
    }
    gcm_open(
        key32,
        nonce16,
        sealed_data,
        &[],
        "Truncated AES-256-GCM(16) ciphertext",
        "AES-256-GCM(16) authentication tag mismatch",
    )
}

// =========================================================================
// RFC 8439 ChaCha20-Poly1305 (for iPad / Apple StarRiver peers)
// =========================================================================

pub fn chacha20_poly1305_encrypt(
    key32: &[u8],
    nonce12: &[u8],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key32.len() != 32 || nonce12.len() != 12 {
        return Err(StarRiverError::argument(
            "Invalid ChaCha20-Poly1305 key/nonce",
        ));
    }
    let mut poly_key_block = [0u8; 64];
    chacha20_block(key32, 0, nonce12, &mut poly_key_block);

    let mut out = vec![0u8; plain.len() + 16];
    chacha20_xor(key32, 1, nonce12, plain, &mut out[..plain.len()]);
    let tag = compute_poly1305_aead_tag(&poly_key_block[..32], aad, &out[..plain.len()]);
    out[plain.len()..].copy_from_slice(&tag);
    Ok(out)
}

pub fn chacha20_poly1305_decrypt(
    key32: &[u8],
    nonce12: &[u8],
    aad: &[u8],
    sealed_data: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if key32.len() != 32 || nonce12.len() != 12 {
        return Err(StarRiverError::argument(
            "Invalid ChaCha20-Poly1305 key/nonce",
        ));
    }
    if sealed_data.len() < 16 {
        return Err(StarRiverError::cryptographic(
            "Truncated ChaCha20-Poly1305 ciphertext",
        ));
    }
    let ct_len = sealed_data.len() - 16;
    let ct = &sealed_data[..ct_len];
    let tag = &sealed_data[ct_len..];

    let mut poly_key_block = [0u8; 64];
    chacha20_block(key32, 0, nonce12, &mut poly_key_block);
    let expected = compute_poly1305_aead_tag(&poly_key_block[..32], aad, ct);
    if !ct_eq(&expected, tag) {
        return Err(StarRiverError::cryptographic(
            "ChaCha20-Poly1305 tag mismatch",
        ));
    }
    let mut pt = vec![0u8; ct_len];
    chacha20_xor(key32, 1, nonce12, ct, &mut pt);
    Ok(pt)
}

fn quarter_round(w: &mut [u32; 16], ai: usize, bi: usize, ci: usize, di: usize) {
    let mut a = w[ai];
    let mut b = w[bi];
    let mut c = w[ci];
    let mut d = w[di];
    a = a.wrapping_add(b);
    d ^= a;
    d = d.rotate_left(16);
    c = c.wrapping_add(d);
    b ^= c;
    b = b.rotate_left(12);
    a = a.wrapping_add(b);
    d ^= a;
    d = d.rotate_left(8);
    c = c.wrapping_add(d);
    b ^= c;
    b = b.rotate_left(7);
    w[ai] = a;
    w[bi] = b;
    w[ci] = c;
    w[di] = d;
}

fn chacha20_block(key32: &[u8], counter: u32, nonce12: &[u8], out64: &mut [u8; 64]) {
    let mut st = [0u32; 16];
    st[0] = 0x61707865;
    st[1] = 0x3320646e;
    st[2] = 0x79622d32;
    st[3] = 0x6b206574;
    for i in 0..8 {
        st[4 + i] = u32::from_le_bytes(key32[i * 4..i * 4 + 4].try_into().unwrap());
    }
    st[12] = counter;
    st[13] = u32::from_le_bytes(nonce12[0..4].try_into().unwrap());
    st[14] = u32::from_le_bytes(nonce12[4..8].try_into().unwrap());
    st[15] = u32::from_le_bytes(nonce12[8..12].try_into().unwrap());

    let mut w = st;
    for _ in 0..10 {
        quarter_round(&mut w, 0, 4, 8, 12);
        quarter_round(&mut w, 1, 5, 9, 13);
        quarter_round(&mut w, 2, 6, 10, 14);
        quarter_round(&mut w, 3, 7, 11, 15);
        quarter_round(&mut w, 0, 5, 10, 15);
        quarter_round(&mut w, 1, 6, 11, 12);
        quarter_round(&mut w, 2, 7, 8, 13);
        quarter_round(&mut w, 3, 4, 9, 14);
    }
    for i in 0..16 {
        out64[i * 4..i * 4 + 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
    }
}

fn chacha20_xor(
    key32: &[u8],
    counter: u32,
    nonce12: &[u8],
    input: &[u8],
    output: &mut [u8],
) {
    let mut block = [0u8; 64];
    let mut pos = 0usize;
    let mut ctr = counter;
    while pos < input.len() {
        chacha20_block(key32, ctr, nonce12, &mut block);
        ctr = ctr.wrapping_add(1);
        let take = std::cmp::min(64, input.len() - pos);
        for i in 0..take {
            output[pos + i] = input[pos + i] ^ block[i];
        }
        pos += take;
    }
}

fn poly_p() -> &'static BigUint {
    static P: OnceLock<BigUint> = OnceLock::new();
    P.get_or_init(|| (BigUint::from(1u8) << 130usize) - BigUint::from(5u8))
}

fn compute_poly1305_aead_tag(key32: &[u8], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut r_bytes = key32[..16].to_vec();
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;
    let r = BigUint::from_bytes_le(&r_bytes);
    let s = BigUint::from_bytes_le(&key32[16..32]);
    let p = poly_p();
    let mut acc = BigUint::from(0u8);

    let feed_padded = |data: &[u8], acc: &mut BigUint| {
        let mut pos = 0usize;
        while pos < data.len() {
            let take = std::cmp::min(16, data.len() - pos);
            let mut buf = [0u8; 17];
            buf[..take].copy_from_slice(&data[pos..pos + take]);
            buf[16] = 1;
            let val = BigUint::from_bytes_le(&buf);
            *acc = ((&*acc + val) * &r) % p;
            pos += take;
        }
    };

    feed_padded(aad, &mut acc);
    feed_padded(ct, &mut acc);

    let mut lens = [0u8; 17];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    lens[16] = 1;
    let lens_val = BigUint::from_bytes_le(&lens);
    acc = ((acc + lens_val) * &r) % p;

    let final_val = acc + &s;
    let out_raw = final_val.to_bytes_le();
    let mut tag = [0u8; 16];
    let take = std::cmp::min(16, out_raw.len());
    tag[..take].copy_from_slice(&out_raw[..take]);
    tag
}

// =========================================================================
// RSA-OAEP (Hash=SHA-256, MGF1=SHA-256 OR MGF1=SHA-1)
// =========================================================================

fn empty_sha256() -> [u8; 32] {
    static HASH: OnceLock<[u8; 32]> = OnceLock::new();
    *HASH.get_or_init(|| sha256(&[]))
}

pub fn rsa_oaep_encrypt(
    public_key: &RsaPublicKey,
    plain: &[u8],
    mgf_sha1: bool,
) -> Result<Vec<u8>, StarRiverError> {
    let k = public_key.size();
    let h_len = 32usize;
    if plain.len() > k.saturating_sub(2 * h_len + 2) {
        return Err(StarRiverError::cryptographic("OAEP plaintext too long"));
    }
    let db_len = k - h_len - 1;
    let mut db = vec![0u8; db_len];
    db[..h_len].copy_from_slice(&empty_sha256());
    let ps_len = db_len - h_len - 1 - plain.len();
    db[h_len + ps_len] = 0x01;
    db[h_len + ps_len + 1..].copy_from_slice(plain);

    let mut seed = random_bytes(h_len);
    let db_mask = mgf1(&seed, db_len, mgf_sha1);
    for i in 0..db_len {
        db[i] ^= db_mask[i];
    }
    let seed_mask = mgf1(&db, h_len, mgf_sha1);
    for i in 0..h_len {
        seed[i] ^= seed_mask[i];
    }

    let mut em = vec![0u8; k];
    em[0] = 0x00;
    em[1..1 + h_len].copy_from_slice(&seed);
    em[1 + h_len..].copy_from_slice(&db);

    let m = BigUint::from_bytes_be(&em);
    let c = m.modpow(public_key.e(), public_key.n());
    to_fixed_big_endian(&c, k)
}

pub fn rsa_oaep_decrypt(
    private_key: &RsaPrivateKey,
    cipher: &[u8],
    mgf_sha1: bool,
) -> Result<Vec<u8>, StarRiverError> {
    let k = private_key.size();
    let h_len = 32usize;
    if cipher.len() != k || k < 2 * h_len + 2 {
        return Err(StarRiverError::cryptographic(
            "Invalid OAEP ciphertext length",
        ));
    }
    let c = BigUint::from_bytes_be(cipher);
    let m = c.modpow(private_key.d(), private_key.n());
    let em = to_fixed_big_endian(&m, k)?;
    if em[0] != 0x00 {
        return Err(StarRiverError::cryptographic("OAEP leading byte non-zero"));
    }
    let db_len = k - h_len - 1;
    let mut masked_seed = em[1..1 + h_len].to_vec();
    let mut masked_db = em[1 + h_len..1 + h_len + db_len].to_vec();

    let seed_mask = mgf1(&masked_db, h_len, mgf_sha1);
    for i in 0..h_len {
        masked_seed[i] ^= seed_mask[i];
    }
    let db_mask = mgf1(&masked_seed, db_len, mgf_sha1);
    for i in 0..db_len {
        masked_db[i] ^= db_mask[i];
    }

    if !ct_eq(&masked_db[..h_len], &empty_sha256()) {
        return Err(StarRiverError::cryptographic("OAEP lHash mismatch"));
    }
    let mut idx = h_len;
    while idx < db_len && masked_db[idx] == 0x00 {
        idx += 1;
    }
    if idx >= db_len || masked_db[idx] != 0x01 {
        return Err(StarRiverError::cryptographic("OAEP delimiter missing"));
    }
    Ok(masked_db[idx + 1..].to_vec())
}

fn mgf1(seed: &[u8], mask_len: usize, sha1: bool) -> Vec<u8> {
    let h_len = if sha1 { 20 } else { 32 };
    let mut result = vec![0u8; mask_len];
    let mut input = vec![0u8; seed.len() + 4];
    input[..seed.len()].copy_from_slice(seed);
    let mut written = 0usize;
    let mut counter: u32 = 0;
    while written < mask_len {
        input[seed.len()..].copy_from_slice(&counter.to_be_bytes());
        counter = counter.wrapping_add(1);
        let hash: Vec<u8> = if sha1 {
            Sha1::digest(&input).to_vec()
        } else {
            Sha256::digest(&input).to_vec()
        };
        let take = std::cmp::min(h_len, mask_len - written);
        result[written..written + take].copy_from_slice(&hash[..take]);
        written += take;
    }
    result
}

fn to_fixed_big_endian(value: &BigUint, length: usize) -> Result<Vec<u8>, StarRiverError> {
    let raw = value.to_bytes_be();
    // BigUint::to_bytes_be returns [0] for zero.
    let raw_slice: &[u8] = if raw == [0] && length > 0 { &[] } else { &raw };
    if raw_slice.len() == length {
        return Ok(raw_slice.to_vec());
    }
    if raw_slice.len() > length {
        // Allow leading zero bytes only.
        let extra = raw_slice.len() - length;
        if raw_slice[..extra].iter().all(|&b| b == 0) {
            return Ok(raw_slice[extra..].to_vec());
        }
        return Err(StarRiverError::cryptographic(
            "Integer exceeds RSA modulus length",
        ));
    }
    let mut padded = vec![0u8; length];
    padded[length - raw_slice.len()..].copy_from_slice(raw_slice);
    Ok(padded)
}

// =========================================================================
// Handshake & Encrypted Envelopes (Module 9 & Module 21)
// =========================================================================

pub fn seal_handshake_envelope(
    device_hash16: &[u8],
    payload: &[u8],
    sequence: u64,
) -> Result<Vec<u8>, StarRiverError> {
    let len_v = varint_encode(payload.len() as u64)?;
    let mut env = vec![0u8; 16 + 4 + len_v.len() + payload.len()];
    env[..16].copy_from_slice(&device_hash16[..16]);
    env[16] = 0x81;
    env[17] = 0xE5;
    env[18] = 0x80;
    env[19] = 0x80;
    env[20..20 + len_v.len()].copy_from_slice(&len_v);
    env[20 + len_v.len()..].copy_from_slice(payload);
    frame_encode(ENVELOPE_MODULE, sequence, 0, &env, false)
}

pub fn seal_rsa_envelope(
    device_hash16: &[u8],
    rsa_ciphertext: &[u8],
    sequence: u64,
) -> Result<Vec<u8>, StarRiverError> {
    let meta_rand = random_bytes(8);
    let meta = tlv_encode(1, &meta_rand)?;
    let meta_len_v = varint_encode(meta.len() as u64)?;
    let ct_len_v = varint_encode(rsa_ciphertext.len() as u64)?;
    let mut env = Vec::with_capacity(
        16 + 3 + meta_len_v.len() + meta.len() + ct_len_v.len() + rsa_ciphertext.len(),
    );
    env.extend_from_slice(&device_hash16[..16]);
    env.extend_from_slice(&[0x81, 0xE5, 0x83]);
    env.extend_from_slice(&meta_len_v);
    env.extend_from_slice(&meta);
    env.extend_from_slice(&ct_len_v);
    env.extend_from_slice(rsa_ciphertext);
    frame_encode(ENVELOPE_MODULE, sequence, 0, &env, false)
}

pub fn encrypted_envelope(
    device_hash16: &[u8],
    session_key32: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    let nonce16 = random_bytes(16);
    let meta = tlv_encode(1, &nonce16)?;
    let ct = aes256_gcm_encrypt16(session_key32, &nonce16, body)?;
    let meta_len_v = varint_encode(meta.len() as u64)?;
    let ct_len_v = varint_encode(ct.len() as u64)?;
    let mut env = Vec::with_capacity(
        16 + 3 + meta_len_v.len() + meta.len() + ct_len_v.len() + ct.len(),
    );
    env.extend_from_slice(&device_hash16[..16]);
    env.extend_from_slice(&[0x81, 0xE5, 0x82]);
    env.extend_from_slice(&meta_len_v);
    env.extend_from_slice(&meta);
    env.extend_from_slice(&ct_len_v);
    env.extend_from_slice(&ct);
    Ok(env)
}

pub fn seal_encrypted_frame(
    device_hash16: &[u8],
    session_key32: &[u8],
    body: &[u8],
    sequence: u64,
) -> Result<Vec<u8>, StarRiverError> {
    let env = encrypted_envelope(device_hash16, session_key32, body)?;
    frame_encode(ENVELOPE_MODULE, sequence, 0, &env, true)
}

pub fn envelope_mode(wire_frame: &[u8]) -> Option<u8> {
    if wire_frame.len() < FRAME_HEADER_SIZE + 19 {
        return None;
    }
    if u32::from_le_bytes(wire_frame[4..8].try_into().ok()?) != ENVELOPE_MODULE {
        return None;
    }
    let payload = &wire_frame[FRAME_HEADER_SIZE..];
    let mut off = 16usize;
    let magic = varint_decode(payload, &mut off).ok()?;
    let ver = varint_decode(payload, &mut off).ok()?;
    let mode = varint_decode(payload, &mut off).ok()?;
    if magic != 1 || ver != 101 {
        return None;
    }
    Some(mode as u8)
}

#[derive(Debug, Clone)]
pub struct Envelope {
    pub mode: u8,
    pub meta: Vec<u8>,
    pub body: Vec<u8>,
}

pub fn open_envelope_with_meta(wire_frame: &[u8]) -> Result<Envelope, StarRiverError> {
    if wire_frame.len() < FRAME_HEADER_SIZE + 16 {
        return Err(StarRiverError::invalid_data("Truncated envelope"));
    }
    let module = u32::from_le_bytes(wire_frame[4..8].try_into().unwrap());
    if module != ENVELOPE_MODULE {
        return Err(StarRiverError::invalid_data(format!(
            "Not module 9 (got {})",
            module
        )));
    }
    let payload = &wire_frame[FRAME_HEADER_SIZE..];
    let mut off = 16usize;
    let magic = varint_decode(payload, &mut off)?;
    let ver = varint_decode(payload, &mut off)?;
    let mode = varint_decode(payload, &mut off)?;
    let meta_len_u = varint_decode(payload, &mut off)?;
    if meta_len_u > i32::MAX as u64 {
        return Err(StarRiverError::invalid_data("Truncated envelope meta"));
    }
    let meta_len = meta_len_u as usize;
    if magic != 1 || ver != 101 {
        return Err(StarRiverError::invalid_data(format!(
            "Bad envelope magic/ver ({}/{})",
            magic, ver
        )));
    }
    if off + meta_len > payload.len() {
        return Err(StarRiverError::invalid_data("Truncated envelope meta"));
    }
    let meta = payload[off..off + meta_len].to_vec();
    off += meta_len;
    let body_len_u = varint_decode(payload, &mut off)?;
    if body_len_u > i32::MAX as u64 {
        return Err(StarRiverError::invalid_data("Envelope body length mismatch"));
    }
    let body_len = body_len_u as usize;
    if off + body_len != payload.len() {
        return Err(StarRiverError::invalid_data("Envelope body length mismatch"));
    }
    Ok(Envelope {
        mode: mode as u8,
        meta,
        body: payload[off..off + body_len].to_vec(),
    })
}

pub fn open_encrypted_channel_frame(
    wire_frame: &[u8],
    session_key32: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    let env = open_envelope_with_meta(wire_frame)?;
    if env.mode != 2 {
        return Err(StarRiverError::invalid_data(format!(
            "Expected envelope mode 2, got {}",
            env.mode
        )));
    }
    let nonce = require_tlv(&env.meta, 1)?;
    if nonce.len() == 16 {
        aes256_gcm_decrypt16(session_key32, &nonce, &env.body)
    } else if nonce.len() == 12 {
        aes256_gcm_decrypt12(session_key32, &nonce, &env.body, &[])
    } else {
        Err(StarRiverError::invalid_data(format!(
            "Unexpected nonce length {}",
            nonce.len()
        )))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelHeader {
    pub f0: u32,
    pub f1: u32,
    pub f2: u64,
    pub f3: u32,
    pub f4: u32,
}

pub fn seal_channel_frame(
    session_key32: &[u8],
    header: (u32, u32, u64, u32, u32),
    plain: &[u8],
    sequence: u64,
) -> Result<Vec<u8>, StarRiverError> {
    let nonce = random_bytes(12);
    let sealed_data = aes256_gcm_encrypt12(session_key32, &nonce, plain, &[])?;
    let payload_len = 12 + sealed_data.len();
    let mut inner = vec![0u8; FRAME_HEADER_SIZE + payload_len];
    inner[0..4].copy_from_slice(&header.0.to_le_bytes());
    inner[4..8].copy_from_slice(&header.1.to_le_bytes());
    inner[8..16].copy_from_slice(&header.2.to_le_bytes());
    inner[16..20].copy_from_slice(&header.3.to_le_bytes());
    inner[20..24].copy_from_slice(&(payload_len as u32).to_le_bytes());
    inner[24..36].copy_from_slice(&nonce);
    inner[36..].copy_from_slice(&sealed_data);
    frame_encode(CHANNEL_MODULE, sequence, 0, &inner, false)
}

pub fn parse_channel_frame(
    wire_frame: &[u8],
    session_key32: &[u8],
) -> Result<(ChannelHeader, Vec<u8>), StarRiverError> {
    if wire_frame.len() < 2 * FRAME_HEADER_SIZE + 28 {
        return Err(StarRiverError::invalid_data("Truncated channel frame"));
    }
    let outer_mod = u32::from_le_bytes(wire_frame[4..8].try_into().unwrap());
    let outer_len = u32::from_le_bytes(wire_frame[20..24].try_into().unwrap());
    if outer_mod != CHANNEL_MODULE || outer_len as usize != wire_frame.len() - FRAME_HEADER_SIZE {
        return Err(StarRiverError::invalid_data(
            "Malformed channel frame outer header",
        ));
    }
    let inner = &wire_frame[FRAME_HEADER_SIZE..];
    let hdr = ChannelHeader {
        f0: u32::from_le_bytes(inner[0..4].try_into().unwrap()),
        f1: u32::from_le_bytes(inner[4..8].try_into().unwrap()),
        f2: u64::from_le_bytes(inner[8..16].try_into().unwrap()),
        f3: u32::from_le_bytes(inner[16..20].try_into().unwrap()),
        f4: u32::from_le_bytes(inner[20..24].try_into().unwrap()),
    };
    if hdr.f4 as usize != wire_frame.len() - 2 * FRAME_HEADER_SIZE {
        return Err(StarRiverError::invalid_data(
            "Inner channel frame length mismatch",
        ));
    }
    let plain = aes256_gcm_decrypt12(
        session_key32,
        &inner[24..36],
        &inner[36..],
        &[],
    )?;
    Ok((hdr, plain))
}

pub fn bytes_frame(
    byte_key32: &[u8],
    plain: &[u8],
    sequence: u32,
) -> Result<Vec<u8>, StarRiverError> {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&sequence.to_le_bytes());
    OsRng.fill_bytes(&mut nonce[4..12]);
    let sealed_data = aes256_gcm_encrypt12(byte_key32, &nonce, plain, &[])?;
    let payload_len = 12 + sealed_data.len();
    let mut out = vec![0u8; 16 + payload_len];
    out[0..4].copy_from_slice(&FRAME_MAGIC_WORD.to_le_bytes());
    out[4..8].copy_from_slice(&sequence.to_le_bytes());
    out[8..12].copy_from_slice(&0u32.to_le_bytes());
    out[12..16].copy_from_slice(&(payload_len as u32).to_le_bytes());
    out[16..28].copy_from_slice(&nonce);
    out[28..].copy_from_slice(&sealed_data);
    Ok(out)
}

// =========================================================================
// DFile Wire & Crypto Helpers
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DFilePacketHeader {
    pub kind: u8,
    pub flags: u8,
    pub session: u16,
    pub trans: u16,
    pub size: usize,
}

pub fn assemble_dfile_packet(
    kind: u8,
    flags: u8,
    session: u16,
    transaction: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; 8 + payload.len()];
    out[0] = kind;
    out[1] = flags;
    out[2..4].copy_from_slice(&session.to_be_bytes());
    out[4..6].copy_from_slice(&transaction.to_be_bytes());
    out[6..8].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[8..].copy_from_slice(payload);
    out
}

pub fn parse_dfile_header(data: &[u8]) -> Result<DFilePacketHeader, StarRiverError> {
    if data.len() < 8 {
        return Err(StarRiverError::invalid_data("Truncated DFile header"));
    }
    let kind = data[0];
    if !(1..=31).contains(&kind) {
        return Err(StarRiverError::invalid_data(format!(
            "Bad DFile kind {}",
            kind
        )));
    }
    Ok(DFilePacketHeader {
        kind,
        flags: data[1],
        session: u16::from_be_bytes([data[2], data[3]]),
        trans: u16::from_be_bytes([data[4], data[5]]),
        size: u16::from_be_bytes([data[6], data[7]]) as usize,
    })
}

pub fn build_receiver_settings(data_frame_size: u16, encrypt_headers: bool) -> Vec<u8> {
    let mut p = vec![0u8; 100];
    p[0..2].copy_from_slice(&1472u16.to_be_bytes());
    p[2..4].copy_from_slice(&2u16.to_be_bytes());
    p[4..8].copy_from_slice(&1u32.to_be_bytes());
    p[8..12].copy_from_slice(&0u32.to_be_bytes());
    p[12..16].copy_from_slice(&0u32.to_be_bytes());
    p[16..20].copy_from_slice(&(data_frame_size as u32).to_be_bytes());
    p[20..24].copy_from_slice(&(if encrypt_headers { 0x100u32 } else { 0u32 }).to_be_bytes());
    p[91] = if encrypt_headers { 1 } else { 0 };
    p[92..96].copy_from_slice(&0u32.to_be_bytes());
    p[96..100].copy_from_slice(&OUR_CIPHER_CAPS.to_be_bytes());
    assemble_dfile_packet(8, 0, 0, 0, &p)
}

pub fn build_sender_settings(peer_kind: StarRiverPeerKind, data_frame_size: u16) -> Vec<u8> {
    if peer_kind == StarRiverPeerKind::Apple {
        let mut p = vec![0u8; 103];
        p[0..2].copy_from_slice(&1472u16.to_be_bytes());
        p[2..4].copy_from_slice(&2u16.to_be_bytes());
        p[4..8].copy_from_slice(&1u32.to_be_bytes());
        p[8..12].copy_from_slice(&0u32.to_be_bytes());
        p[12..16].copy_from_slice(&0x40u32.to_be_bytes());
        p[16..20].copy_from_slice(&(data_frame_size as u32).to_be_bytes());
        p[20..24].copy_from_slice(&0x36Cu32.to_be_bytes());
        p[24..24 + 7].copy_from_slice(b"unknown");
        p[89] = 1;
        p[90] = 0;
        p[91..95].copy_from_slice(&1u32.to_le_bytes());
        p[95..99].copy_from_slice(&10u32.to_le_bytes());
        p[99..103].copy_from_slice(&OUR_CIPHER_CAPS.to_le_bytes());
        assemble_dfile_packet(8, 0, 0, 0, &p)
    } else {
        let mut p = vec![0u8; 100];
        p[0..2].copy_from_slice(&1472u16.to_be_bytes());
        p[2..4].copy_from_slice(&2u16.to_be_bytes());
        p[4..8].copy_from_slice(&1u32.to_be_bytes());
        p[8..12].copy_from_slice(&0u32.to_be_bytes());
        p[12..16].copy_from_slice(&0u32.to_be_bytes());
        p[16..20].copy_from_slice(&(data_frame_size as u32).to_be_bytes());
        p[20..24].copy_from_slice(&0x144u32.to_be_bytes());
        p[91] = 1;
        p[92..96].copy_from_slice(&0u32.to_be_bytes());
        p[96..100].copy_from_slice(&1u32.to_be_bytes());
        assemble_dfile_packet(8, 0, 0, 0, &p)
    }
}

pub fn build_congest_frame() -> Vec<u8> {
    let payload: [u8; 24] = [
        0x00, 0x00, 0x01, 0xb0, 0x00, 0x00, 0x01, 0xb0, 0xff, 0xff, 0xff, 0xea, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0,
    ];
    assemble_dfile_packet(11, 0, 0, 0, &payload)
}

pub fn settings_cipher_caps(payload: &[u8]) -> Option<u32> {
    if payload.len() < 4 {
        return None;
    }
    let t = &payload[payload.len() - 4..];
    Some(if payload.len() >= 103 {
        u32::from_le_bytes(t.try_into().unwrap())
    } else {
        u32::from_be_bytes(t.try_into().unwrap())
    })
}

pub fn negotiate_cipher(
    peer_caps: Option<u32>,
    hint: StarRiverPeerKind,
    settings_payload: &[u8],
) -> (DFileCipher, StarRiverPeerKind) {
    let mut pk = hint;
    let encrypt_headers = if settings_payload.len() >= 92 {
        if settings_payload.len() >= 103 {
            settings_payload[89] != 0
        } else {
            settings_payload[91] != 0
        }
    } else {
        true
    };

    if let Some(c) = peer_caps {
        let has_aes = (c & CIPHER_AES) != 0;
        let has_chacha = (c & CIPHER_CHACHA) != 0;
        if has_chacha {
            pk = if has_aes {
                StarRiverPeerKind::Harmony
            } else {
                StarRiverPeerKind::Apple
            };
        }
        if !has_aes && has_chacha {
            return (DFileCipher::ChaCha20Poly1305, pk);
        }
        if has_aes {
            return (DFileCipher::Aes128Gcm, pk);
        }
        if has_chacha {
            return (DFileCipher::ChaCha20Poly1305, pk);
        }
        if settings_payload.len() < 103 && encrypt_headers && (c & 1) != 0 {
            return (DFileCipher::Aes128Gcm, pk);
        }
        return (DFileCipher::Clear, pk);
    }
    (
        if pk == StarRiverPeerKind::Apple {
            DFileCipher::ChaCha20Poly1305
        } else {
            DFileCipher::Aes128Gcm
        },
        pk,
    )
}

pub fn dfile_timestamp(peer_kind: StarRiverPeerKind) -> u64 {
    if peer_kind == StarRiverPeerKind::Apple {
        // Best-effort equivalent of Environment.TickCount64 * 1000 (monotonic ms since process start).
        static START: OnceLock<std::time::Instant> = OnceLock::new();
        let start = START.get_or_init(std::time::Instant::now);
        let ms = start.elapsed().as_millis() as i64;
        (ms * 1000) as u64
    } else {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        (ms * 1000) as u64
    }
}

fn dfile_aead_seal(
    cipher: DFileCipher,
    key32: &[u8],
    nonce12: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    match cipher {
        DFileCipher::Clear => Ok(plain.to_vec()),
        DFileCipher::Aes128Gcm => aes128_gcm_encrypt_aad(key32, nonce12, plain, &DFILE_AAD),
        DFileCipher::ChaCha20Poly1305 => chacha20_poly1305_encrypt(key32, nonce12, &DFILE_AAD, plain),
    }
}

fn dfile_aead_open(
    cipher: DFileCipher,
    key32: &[u8],
    nonce12: &[u8],
    sealed_data: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    match cipher {
        DFileCipher::Clear => Ok(sealed_data.to_vec()),
        DFileCipher::Aes128Gcm => {
            aes128_gcm_decrypt_aad(key32, nonce12, sealed_data, &DFILE_AAD)
        }
        DFileCipher::ChaCha20Poly1305 => {
            chacha20_poly1305_decrypt(key32, nonce12, &DFILE_AAD, sealed_data)
        }
    }
}

pub fn dfile_seal_control(
    cipher: DFileCipher,
    peer_kind: StarRiverPeerKind,
    file_key32: &[u8],
    packet: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    let header = parse_dfile_header(packet)?;
    if header.size != packet.len() - 8 {
        return Err(StarRiverError::invalid_data("Bad DFile packet size"));
    }
    if cipher == DFileCipher::Clear {
        return Ok(packet.to_vec());
    }
    let nonce = random_bytes(12);
    let mut plain = vec![0u8; 8 + packet.len()];
    plain[0..8].copy_from_slice(&dfile_timestamp(peer_kind).to_be_bytes());
    plain[8..].copy_from_slice(packet);
    let sealed_data = dfile_aead_seal(cipher, file_key32, &nonce, &plain)?;
    let mut body = Vec::with_capacity(sealed_data.len() + 12);
    body.extend_from_slice(&sealed_data);
    body.extend_from_slice(&nonce);
    Ok(assemble_dfile_packet(
        header.kind,
        header.flags,
        header.session,
        header.trans,
        &body,
    ))
}

pub fn dfile_open_control(
    cipher: DFileCipher,
    file_key32: &[u8],
    header: (u8, u8, u16, u16),
    payload: &[u8],
) -> Result<Vec<u8>, StarRiverError> {
    if cipher == DFileCipher::Clear {
        return Ok(payload.to_vec());
    }
    if payload.len() < 44 {
        return Err(StarRiverError::invalid_data(
            "Truncated DFile control block",
        ));
    }
    let split = payload.len() - 12;
    let plain = dfile_aead_open(
        cipher,
        file_key32,
        &payload[split..],
        &payload[..split],
    )?;
    if plain.len() < 16 {
        return Err(StarRiverError::invalid_data(
            "Truncated decrypted DFile control",
        ));
    }
    let inner = parse_dfile_header(&plain[8..])?;
    if inner.kind != header.0
        || inner.flags != header.1
        || inner.session != header.2
        || inner.trans != header.3
    {
        return Err(StarRiverError::invalid_data(
            "DFile control header mismatch",
        ));
    }
    Ok(plain[8..].to_vec())
}

pub fn dfile_build_data_block(
    cipher: DFileCipher,
    file_key32: &[u8],
    content: &[u8],
    sequence: u32,
    flags: u8,
    file_id: u16,
    trans: u16,
) -> Result<Vec<u8>, StarRiverError> {
    let nonce = random_bytes(12);
    let mut plain = vec![0u8; 8 + content.len()];
    plain[0..2].copy_from_slice(&file_id.to_be_bytes());
    plain[2..6].copy_from_slice(&sequence.to_be_bytes());
    plain[6..8].copy_from_slice(&trans.to_be_bytes());
    plain[8..].copy_from_slice(content);

    let sealed_data = dfile_aead_seal(cipher, file_key32, &nonce, &plain)?;
    let mut payload = vec![0u8; 6 + sealed_data.len() + 12];
    payload[0..2].copy_from_slice(&file_id.to_be_bytes());
    payload[2..6].copy_from_slice(&sequence.to_be_bytes());
    payload[6..6 + sealed_data.len()].copy_from_slice(&sealed_data);
    payload[6 + sealed_data.len()..].copy_from_slice(&nonce);
    Ok(assemble_dfile_packet(4, flags, 0, trans, &payload))
}

pub fn dfile_parse_chunk(
    cipher: DFileCipher,
    file_key32: &[u8],
    payload: &[u8],
) -> Result<(u16, u32, Vec<u8>), StarRiverError> {
    if payload.len() < 6 + 16 + 12 {
        return Err(StarRiverError::invalid_data("Truncated DFile chunk"));
    }
    let file_id = u16::from_be_bytes([payload[0], payload[1]]);
    let seq = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    let rest = &payload[6..];
    let split = rest.len() - 12;
    let plain = dfile_aead_open(cipher, file_key32, &rest[split..], &rest[..split])?;
    if plain.len() < 8 {
        return Err(StarRiverError::invalid_data("Truncated decrypted chunk"));
    }
    Ok((file_id, seq, plain[8..].to_vec()))
}

pub fn dfile_parse_chunk_into(
    cipher: DFileCipher,
    file_key32: &[u8],
    payload: &[u8],
    destination: &mut [u8],
) -> Result<(u16, u32, usize), StarRiverError> {
    if cipher == DFileCipher::Clear {
        if payload.len() < 6 + 8 {
            return Err(StarRiverError::invalid_data("Truncated DFile chunk"));
        }
    } else if payload.len() < 6 + 16 + 12 {
        return Err(StarRiverError::invalid_data("Truncated DFile chunk"));
    }
    let file_id = u16::from_be_bytes([payload[0], payload[1]]);
    let seq = u32::from_be_bytes([payload[2], payload[3], payload[4], payload[5]]);
    let rest = &payload[6..];
    if rest.len() < 12 {
        return Err(StarRiverError::invalid_data(
            "Truncated DFile chunk nonce",
        ));
    }
    let split = rest.len() - 12;
    let nonce = &rest[split..];
    let sealed_data = &rest[..split];

    if cipher == DFileCipher::Aes128Gcm {
        if sealed_data.len() < 16 {
            return Err(StarRiverError::invalid_data("Truncated decrypted chunk"));
        }
        let plain_len = sealed_data.len() - 16;
        if plain_len < 8 {
            return Err(StarRiverError::invalid_data("Truncated decrypted chunk"));
        }
        let plain = aes128_gcm_decrypt_aad(file_key32, nonce, sealed_data, &DFILE_AAD)?;
        let content_length = plain.len() - 8;
        if destination.len() < content_length {
            return Err(StarRiverError::argument(
                "Destination is too short. (Parameter 'destination')",
            ));
        }
        destination[..content_length].copy_from_slice(&plain[8..]);
        return Ok((file_id, seq, content_length));
    }

    let opened = dfile_aead_open(cipher, file_key32, nonce, sealed_data)?;
    if opened.len() < 8 {
        return Err(StarRiverError::invalid_data("Truncated decrypted chunk"));
    }
    let content_length = opened.len() - 8;
    if destination.len() < content_length {
        return Err(StarRiverError::argument(
            "Destination is too short. (Parameter 'destination')",
        ));
    }
    destination[..content_length].copy_from_slice(&opened[8..]);
    Ok((file_id, seq, content_length))
}

pub fn dfile_build_data_block_into(
    cipher: DFileCipher,
    file_key32: &[u8],
    content: &[u8],
    sequence: u32,
    flags: u8,
    file_id: u16,
    trans: u16,
    destination: &mut [u8],
) -> Result<usize, StarRiverError> {
    if cipher == DFileCipher::Aes128Gcm {
        let plain_len = 8 + content.len();
        let sealed_len = plain_len + 16;
        let payload_len = 6 + sealed_len + 12;
        let total = 8 + payload_len;
        if destination.len() < total {
            return Err(StarRiverError::argument(
                "destination too small (Parameter 'destination')",
            ));
        }
        let dest = &mut destination[..total];
        dest[0] = 4;
        dest[1] = flags;
        dest[2..4].copy_from_slice(&0u16.to_be_bytes());
        dest[4..6].copy_from_slice(&trans.to_be_bytes());
        dest[6..8].copy_from_slice(&(payload_len as u16).to_be_bytes());
        dest[8..10].copy_from_slice(&file_id.to_be_bytes());
        dest[10..14].copy_from_slice(&sequence.to_be_bytes());

        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let mut plain = vec![0u8; plain_len];
        plain[0..2].copy_from_slice(&file_id.to_be_bytes());
        plain[2..6].copy_from_slice(&sequence.to_be_bytes());
        plain[6..8].copy_from_slice(&trans.to_be_bytes());
        plain[8..].copy_from_slice(content);
        // 14 = 8-byte header + 6-byte (fileId, seq)
        const SEALED_OFF: usize = 14;
        let sealed = aes128_gcm_encrypt_aad(file_key32, &nonce, &plain, &DFILE_AAD)?;
        dest[SEALED_OFF..SEALED_OFF + sealed_len].copy_from_slice(&sealed);
        dest[SEALED_OFF + sealed_len..SEALED_OFF + sealed_len + 12].copy_from_slice(&nonce);
        return Ok(total);
    }

    let frame = dfile_build_data_block(
        cipher,
        file_key32,
        content,
        sequence,
        flags,
        file_id,
        trans,
    )?;
    if destination.len() < frame.len() {
        return Err(StarRiverError::argument(
            "Destination is too short. (Parameter 'destination')",
        ));
    }
    destination[..frame.len()].copy_from_slice(&frame);
    Ok(frame.len())
}

pub fn dfile_build_manifest_packets(
    entries: &[(u16, u64, String)],
    trans: u16,
) -> Result<Vec<Vec<u8>>, StarRiverError> {
    const FRAME_BUDGET: usize = 1423;
    let count = entries.len() as u16;
    let mut frames = Vec::new();
    let mut buf: Vec<u8> = Vec::with_capacity(FRAME_BUDGET);
    let reset_buf = |buf: &mut Vec<u8>| {
        buf.clear();
        buf.push((count >> 8) as u8);
        buf.push((count & 0xFF) as u8);
    };
    reset_buf(&mut buf);
    let mut in_frame = 0usize;

    for (id, size, rel) in entries {
        let name_bytes = rel.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > 255 {
            return Err(StarRiverError::invalid_data(format!(
                "Invalid manifest filename length: {}",
                name_bytes.len()
            )));
        }
        let mut unit = vec![0u8; 12 + name_bytes.len()];
        unit[0..2].copy_from_slice(&id.to_be_bytes());
        unit[2..10].copy_from_slice(&size.to_be_bytes());
        unit[10..12].copy_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        unit[12..].copy_from_slice(name_bytes);

        if buf.len() + unit.len() > FRAME_BUDGET && in_frame > 0 {
            frames.push(assemble_dfile_packet(1, 0, 0, trans, &buf));
            reset_buf(&mut buf);
            in_frame = 0;
        }
        buf.extend_from_slice(&unit);
        in_frame += 1;
    }
    if in_frame > 0 {
        frames.push(assemble_dfile_packet(1, 0, 0, trans, &buf));
    }
    Ok(frames)
}

pub fn run_crypto_self_test() -> bool {
    // 1. Varint roundtrip
    for v in [0u64, 1, 127, 128, 255, 16383, 16384, VARINT_MAX] {
        let enc = match varint_encode(v) {
            Ok(e) => e,
            Err(_) => return false,
        };
        let mut off = 0usize;
        match varint_decode(&enc, &mut off) {
            Ok(dec) if dec == v && off == enc.len() => {}
            _ => return false,
        }
    }
    // 2. AES-256-GCM 16-byte nonce roundtrip & tamper detection
    let key32 = vec![7u8; 32];
    let nonce16 = vec![3u8; 16];
    let sealed16 = match aes256_gcm_encrypt16(&key32, &nonce16, b"hello-starriver-16") {
        Ok(v) => v,
        Err(_) => return false,
    };
    match aes256_gcm_decrypt16(&key32, &nonce16, &sealed16) {
        Ok(p) if p == b"hello-starriver-16" => {}
        _ => return false,
    }
    let mut tampered = sealed16.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0xFF;
    }
    if aes256_gcm_decrypt16(&key32, &nonce16, &tampered).is_ok() {
        return false;
    }

    // 3. ChaCha20-Poly1305 RFC 8439 roundtrip
    let nonce12 = vec![5u8; 12];
    let cc_sealed = match chacha20_poly1305_encrypt(&key32, &nonce12, &DFILE_AAD, b"chacha-test-ok") {
        Ok(v) => v,
        Err(_) => return false,
    };
    match chacha20_poly1305_decrypt(&key32, &nonce12, &DFILE_AAD, &cc_sealed) {
        Ok(p) if p == b"chacha-test-ok" => {}
        _ => return false,
    }

    // 4. RSA-2048 OAEP both MGF1-SHA256 & MGF1-SHA1
    let rsa = match RsaPrivateKey::new(&mut OsRng, 2048) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let pub_key = RsaPublicKey::from(&rsa);
    let msg = random_bytes(48);
    for mgf_sha1 in [false, true] {
        let ct = match rsa_oaep_encrypt(&pub_key, &msg, mgf_sha1) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let pt = match rsa_oaep_decrypt(&rsa, &ct, mgf_sha1) {
            Ok(v) => v,
            Err(_) => return false,
        };
        if pt != msg {
            return false;
        }
    }
    true
}
