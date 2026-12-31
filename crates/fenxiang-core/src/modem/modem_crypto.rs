// SPDX-License-Identifier: MIT
// Clean-room implementation for communication sharing (HiChain v2 EC-SPEKE, DM AES-GCM, SoftBus AES-GCM).

use crate::modem::{decode_hex, json_object, JsonValue, ModemError};
use crate::protocol::hex_lower;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::BigUint;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::sync::OnceLock;

type HmacSha256 = Hmac<Sha256>;

fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn sha256(data: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().to_vec()
}

const GCM_IV_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v: u128 = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, ciphertext: &[u8]) -> [u8; 16] {
    let mut y: u128 = 0;
    for chunk in ciphertext.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        y ^= u128::from_be_bytes(block);
        y = gf_mul(y, h);
    }
    let mut length_block = [0u8; 16];
    // AAD length is always zero for the call sites in this module.
    length_block[8..16].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    y ^= u128::from_be_bytes(length_block);
    y = gf_mul(y, h);
    y.to_be_bytes()
}

fn make_j0(nonce: &[u8]) -> [u8; 16] {
    let mut j0 = [0u8; 16];
    j0[..GCM_IV_LEN].copy_from_slice(&nonce[..GCM_IV_LEN]);
    j0[15] = 1;
    j0
}

fn inc32(counter: &mut [u8; 16]) {
    let value = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
        .wrapping_add(1);
    counter[12..16].copy_from_slice(&value.to_be_bytes());
}

fn aes_ctr_xor(cipher: &Aes256, j0: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut counter = *j0;
    let mut output = Vec::with_capacity(input.len());
    for chunk in input.chunks(16) {
        inc32(&mut counter);
        let mut block = GenericArray::clone_from_slice(&counter);
        cipher.encrypt_block(&mut block);
        for (i, byte) in chunk.iter().enumerate() {
            output.push(byte ^ block[i]);
        }
    }
    output
}

fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), ModemError> {
    let cipher = Aes256::new_from_slice(key)
        .map_err(|_| ModemError::argument("Key must be 32 bytes.", "key"))?;
    let mut h_block = GenericArray::clone_from_slice(&[0u8; 16]);
    cipher.encrypt_block(&mut h_block);
    let h = u128::from_be_bytes(h_block.into());

    let j0 = make_j0(nonce);
    let ciphertext = aes_ctr_xor(&cipher, &j0, plaintext);
    let mut tag = ghash(h, &ciphertext);
    let mut s0 = GenericArray::clone_from_slice(&j0);
    cipher.encrypt_block(&mut s0);
    for i in 0..GCM_TAG_LEN {
        tag[i] ^= s0[i];
    }
    Ok((ciphertext, tag))
}

fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, ModemError> {
    let cipher = Aes256::new_from_slice(key)
        .map_err(|_| ModemError::argument("Key must be 32 bytes.", "key"))?;
    let mut h_block = GenericArray::clone_from_slice(&[0u8; 16]);
    cipher.encrypt_block(&mut h_block);
    let h = u128::from_be_bytes(h_block.into());

    let j0 = make_j0(nonce);
    let mut expected_tag = ghash(h, ciphertext);
    let mut s0 = GenericArray::clone_from_slice(&j0);
    cipher.encrypt_block(&mut s0);
    for i in 0..GCM_TAG_LEN {
        expected_tag[i] ^= s0[i];
    }

    let mut mismatch: u8 = 0;
    for i in 0..GCM_TAG_LEN {
        let provided = if i < tag.len() { tag[i] } else { 0 };
        mismatch |= expected_tag[i] ^ provided;
    }
    if mismatch != 0 || tag.len() != GCM_TAG_LEN {
        return Err(ModemError::crypto(
            "The computed authentication tag did not match the input authentication tag.",
        ));
    }

    Ok(aes_ctr_xor(&cipher, &j0, ciphertext))
}

/// Port of HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, outputLen, salt, info).
pub fn hkdf_sha256(ikm: &[u8], output_length: usize, salt: &[u8], info: &[u8]) -> Vec<u8> {
    let mut extract = <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC accepts any key length");
    extract.update(ikm);
    let prk = extract.finalize().into_bytes();

    let mut okm = Vec::with_capacity(output_length);
    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < output_length {
        let mut expand = <HmacSha256 as Mac>::new_from_slice(&prk).expect("HMAC accepts any key length");
        expand.update(&previous);
        expand.update(info);
        expand.update(&[counter]);
        previous = expand.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&previous);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(output_length);
    okm
}

fn prime() -> &'static BigUint {
    static PRIME: OnceLock<BigUint> = OnceLock::new();
    PRIME.get_or_init(|| (BigUint::from(1u32) << 255usize) - BigUint::from(19u32))
}

fn add_mod(a: &BigUint, b: &BigUint) -> BigUint {
    let p = prime();
    (a + b) % p
}

fn sub_mod(a: &BigUint, b: &BigUint) -> BigUint {
    let p = prime();
    let reduced = b % p;
    ((a + p) - reduced) % p
}

fn mul_mod(a: &BigUint, b: &BigUint) -> BigUint {
    let p = prime();
    (a * b) % p
}

fn mod_pow(base: &BigUint, exponent: &BigUint) -> BigUint {
    base.modpow(exponent, prime())
}

fn prime_minus(value: u64) -> BigUint {
    prime() - BigUint::from(value)
}

fn to_little_endian_32(value: &BigUint) -> Vec<u8> {
    let raw = value.to_bytes_le();
    let mut result = vec![0u8; 32];
    let copy_len = raw.len().min(32);
    result[..copy_len].copy_from_slice(&raw[..copy_len]);
    result
}

/// Curve25519 Elligator2 HashToPoint matching OpenHarmony `crypto_hash_to_point.c`.
/// Returns a 32-byte little-endian unsigned x-coordinate.
pub fn hash_to_point(secret32: &[u8]) -> Result<Vec<u8>, ModemError> {
    if secret32.len() != 32 {
        return Err(ModemError::argument(
            "Secret must be 32 bytes.",
            "secret32",
        ));
    }

    let mut copy = secret32.to_vec();
    copy[31] &= 0x3F;

    let p = prime();
    let a_in = BigUint::from_bytes_le(&copy);
    let a_squared = mul_mod(&a_in, &a_in);
    let denom = add_mod(
        &BigUint::from(1u8),
        &mul_mod(&BigUint::from(2u8), &a_squared),
    );
    let inv_denom = mod_pow(&denom, &(p - BigUint::from(2u8)));
    let minus_a = prime_minus(486662);
    let b = mul_mod(&minus_a, &inv_denom);

    let b2 = mul_mod(&b, &b);
    let b3 = mul_mod(&b2, &b);
    let curve_a_b2 = mul_mod(&BigUint::from(486662u32), &b2);
    let a_val = add_mod(&add_mod(&b3, &curve_a_b2), &b);

    let c = add_mod(&sub_mod(p, &b), &minus_a);

    let half_pm1 = (p - BigUint::from(1u8)) >> 1usize;
    let res = mod_pow(&a_val, &half_pm1);
    let chosen = if res < half_pm1 { &b } else { &c };
    Ok(to_little_endian_32(chosen))
}

/// RFC 7748 X25519 Montgomery ladder scalar multiplication.
pub fn x25519_scalar_mult(
    scalar32: &[u8],
    u_coord32: &[u8],
    big_endian_input: bool,
    clamp_scalar: bool,
) -> Result<Vec<u8>, ModemError> {
    if scalar32.len() != 32 {
        return Err(ModemError::argument("Scalar must be 32 bytes.", "scalar32"));
    }
    if u_coord32.len() != 32 {
        return Err(ModemError::argument(
            "Coordinate must be 32 bytes.",
            "uCoord32",
        ));
    }

    let mut k_bytes = scalar32.to_vec();
    let mut u_bytes = u_coord32.to_vec();
    if big_endian_input {
        k_bytes.reverse();
        u_bytes.reverse();
    }

    if clamp_scalar {
        k_bytes[0] &= 248;
        k_bytes[31] &= 127;
        k_bytes[31] |= 64;
    }

    u_bytes[31] &= 127;

    let p = prime();
    let k = BigUint::from_bytes_le(&k_bytes);
    let u = BigUint::from_bytes_le(&u_bytes) % p;

    let x1 = u.clone();
    let mut x2 = BigUint::from(1u8);
    let mut z2 = BigUint::from(0u8);
    let mut x3 = u;
    let mut z3 = BigUint::from(1u8);
    let mut swap = false;
    let one = BigUint::from(1u8);

    for t in (0..=254usize).rev() {
        let shifted = k.clone() >> t;
        let kt = !(shifted & &one).eq(&BigUint::from(0u8));
        swap ^= kt;
        if swap {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = kt;

        let a = add_mod(&x2, &z2);
        let aa = mul_mod(&a, &a);
        let b = sub_mod(&x2, &z2);
        let bb = mul_mod(&b, &b);
        let e = sub_mod(&aa, &bb);
        let c = add_mod(&x3, &z3);
        let d = sub_mod(&x3, &z3);
        let da = mul_mod(&d, &a);
        let cb = mul_mod(&c, &b);
        let da_plus_cb = add_mod(&da, &cb);
        x3 = mul_mod(&da_plus_cb, &da_plus_cb);
        let da_minus_cb = sub_mod(&da, &cb);
        z3 = mul_mod(&x1, &mul_mod(&da_minus_cb, &da_minus_cb));
        x2 = mul_mod(&aa, &bb);
        let a24e = mul_mod(&BigUint::from(121665u32), &e);
        z2 = mul_mod(&e, &add_mod(&aa, &a24e));
    }

    if swap {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }

    let z2_inv = mod_pow(&z2, &(p - BigUint::from(2u8)));
    let result = mul_mod(&x2, &z2_inv);
    let mut fixed32 = to_little_endian_32(&result);
    if big_endian_input {
        fixed32.reverse();
    }
    Ok(fixed32)
}

/// Generates a Curve25519 key pair represented as clamped X25519 private scalar
/// and Ed25519 public y-coordinate (little-endian 32 bytes).
pub fn generate_ed25519_agreement_key_pair() -> Result<(Vec<u8>, Vec<u8>), ModemError> {
    let mut x_priv = random_bytes(32);
    x_priv[0] &= 248;
    x_priv[31] &= 127;
    x_priv[31] |= 64;

    let mut base_u = vec![0u8; 32];
    base_u[0] = 9;
    let u_bytes = x25519_scalar_mult(&x_priv, &base_u, false, true)?;
    let p = prime();
    let u = BigUint::from_bytes_le(&u_bytes) % p;
    let one = BigUint::from(1u8);
    let numerator = sub_mod(&u, &one);
    let denominator_inv = mod_pow(&add_mod(&u, &one), &(p - BigUint::from(2u8)));
    let y = mul_mod(&numerator, &denominator_inv);
    let mut y_bytes = to_little_endian_32(&y);
    y_bytes[31] &= 0x7F;
    Ok((x_priv, y_bytes))
}

/// Computes the X25519 shared secret from a local clamped private scalar and a
/// peer Ed25519 public key (little-endian y-coordinate).
pub fn ed25519_agree_shared_secret(
    self_private_key32: &[u8],
    peer_ed25519_public_key32: &[u8],
) -> Result<Vec<u8>, ModemError> {
    if self_private_key32.len() != 32 {
        return Err(ModemError::argument(
            "Private key must be 32 bytes.",
            "selfPrivateKey32",
        ));
    }
    if peer_ed25519_public_key32.len() != 32 {
        return Err(ModemError::argument(
            "Public key must be 32 bytes.",
            "peerEd25519PublicKey32",
        ));
    }

    let mut peer_y = peer_ed25519_public_key32.to_vec();
    peer_y[31] &= 0x7F;
    let p = prime();
    let y = BigUint::from_bytes_le(&peer_y) % p;
    let one = BigUint::from(1u8);
    let numerator = add_mod(&one, &y);
    let denominator_inv = mod_pow(&sub_mod(&one, &y), &(p - BigUint::from(2u8)));
    let u_peer = mul_mod(&numerator, &denominator_inv);
    let u_peer_bytes = to_little_endian_32(&u_peer);
    x25519_scalar_mult(self_private_key32, &u_peer_bytes, false, true)
}

const BASE_INFO_BYTES: &[u8] = b"hichain_speke_base_info";
const SHARED_SECRET_INFO_BYTES: &[u8] = b"hichain_speke_shared_secret_info";
const SESSION_KEY_INFO_BYTES: &[u8] = b"hichain_speke_sessionkey_info";

#[derive(Deserialize)]
struct HiChainEnvelope {
    #[serde(default)]
    msg: Option<Vec<HiChainItem>>,
}

#[derive(Deserialize)]
struct HiChainItem {
    #[serde(rename = "type")]
    item_type: Option<i64>,
    #[serde(default)]
    data: Option<Box<RawValue>>,
}

/// Removes insignificant JSON whitespace while preserving member order and
/// raw string escapes (equivalent to JsonNode.Parse(...).ToJsonString(Compact)).
fn compact_json_preserve_order(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escaped = false;
    for ch in input.chars() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
        } else if ch == '"' {
            in_string = true;
            out.push(ch);
        } else if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
            continue;
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_envelope(
    trimmed: &str,
    missing_msg_message: &str,
) -> Result<HiChainEnvelope, ModemError> {
    let check: Value =
        serde_json::from_str(trimmed).map_err(|e| ModemError::invalid_data(e.to_string()))?;
    if !check.is_object()
        || !check
            .get("msg")
            .map(|v| v.is_array())
            .unwrap_or(false)
    {
        return Err(ModemError::invalid_data(missing_msg_message));
    }
    serde_json::from_str(trimmed).map_err(|e| ModemError::invalid_data(e.to_string()))
}

fn extract_auth_data_from_raw(raw: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(raw).ok()?;
    value
        .as_object()?
        .get("authData")
        .cloned()
}

/// HiChain v2 PIN-based EC-SPEKE client state machine for one-time device binding.
pub struct HiChainPinClient {
    auth_id_self: Vec<u8>,
    self_protected_msg: Vec<u8>,
    peer_protected_msg: Vec<u8>,
    expected_kcf_data_s: Vec<u8>,
    session_key: Vec<u8>,
    request_id_str: String,
}

impl Default for HiChainPinClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HiChainPinClient {
    pub fn new() -> Self {
        Self {
            auth_id_self: Vec::new(),
            self_protected_msg: Vec::new(),
            peer_protected_msg: Vec::new(),
            expected_kcf_data_s: Vec::new(),
            session_key: Vec::new(),
            request_id_str: String::new(),
        }
    }

    /// Derived 32-byte PIN authentication session key after
    /// [`Self::process_server_start_and_build_finish`].
    pub fn session_key(&self) -> Vec<u8> {
        self.session_key.clone()
    }

    /// Builds the HiChain v2 start packet sent inside DeviceManager `MSG_TYPE 120`.
    pub fn build_start_packet(&mut self, logical_session_id: i32) -> String {
        self.request_id_str = logical_session_id.to_string();
        let session_salt = random_bytes(32);
        let auth_id_str = hex_lower(&random_bytes(16));
        self.auth_id_self = auth_id_str.as_bytes().to_vec();

        let cred_url = json_object(vec![
            ("credentialType", JsonValue::Int(0)),
            ("keyType", JsonValue::Int(0)),
            ("trustType", JsonValue::Int(0)),
        ]);

        let handshake_compact = json_object(vec![
            ("vr", JsonValue::Str("2.0.0".to_string())),
            ("salt", JsonValue::Str(to_lower_hex(&session_salt))),
            ("index", JsonValue::Int(1)),
            ("total", JsonValue::Int(1)),
            ("type", JsonValue::Int(0)),
            ("credUrl", JsonValue::Str(cred_url)),
            (
                "ability",
                JsonValue::Array(vec![JsonValue::Raw(json_object(vec![
                    ("protocol", JsonValue::Int(1)),
                    ("tdCmds", JsonValue::Array(Vec::new())),
                ]))]),
            ),
            ("spCmds", JsonValue::Array(Vec::new())),
        ]);

        self.self_protected_msg = append_nul(handshake_compact.as_bytes());

        let auth_data_json = json_object(vec![
            ("event", JsonValue::Int(1)),
            (
                "authIdC",
                JsonValue::Str(to_lower_hex(&self.auth_id_self)),
            ),
        ]);
        let second_data_json = json_object(vec![
            ("protocol", JsonValue::Int(1)),
            ("authData", JsonValue::Raw(auth_data_json)),
        ]);
        let first_msg_json = json_object(vec![
            ("type", JsonValue::Int(1)),
            ("data", JsonValue::Raw(handshake_compact)),
        ]);
        let second_msg_json = json_object(vec![
            ("type", JsonValue::Int(3)),
            ("data", JsonValue::Raw(second_data_json)),
        ]);

        json_object(vec![
            ("requestId", JsonValue::Str(self.request_id_str.clone())),
            (
                "appId",
                JsonValue::Str("ohos.distributedhardware.devicemanager".to_string()),
            ),
            (
                "msg",
                JsonValue::Array(vec![
                    JsonValue::Raw(first_msg_json),
                    JsonValue::Raw(second_msg_json),
                ]),
            ),
        ])
    }

    /// Processes the peer's `MSG_TYPE 130` payload and builds `MSG_TYPE 121`.
    pub fn process_server_start_and_build_finish(
        &mut self,
        server_hi_chain_json: &str,
        pin_code: &str,
        deterministic_esk32: Option<&[u8]>,
    ) -> Result<String, ModemError> {
        if server_hi_chain_json.trim().is_empty() {
            return Err(ModemError::argument(
                "Value cannot be null or whitespace.",
                "serverHiChainJson",
            ));
        }
        if pin_code.trim().is_empty() {
            return Err(ModemError::argument(
                "Value cannot be null or whitespace.",
                "pinCode",
            ));
        }

        let trimmed = server_hi_chain_json.trim_end_matches('\0');
        let envelope = parse_envelope(trimmed, "HiChain start response missing 'msg' array.")?;
        let msg_arr = envelope.msg.unwrap_or_default();

        let mut peer_handshake_raw: Option<String> = None;
        let mut auth_data_elem: Option<Value> = None;

        for item in &msg_arr {
            let Some(item_type) = item.item_type else {
                continue;
            };
            if item_type == 2 {
                if let Some(data) = &item.data {
                    peer_handshake_raw = Some(compact_json_preserve_order(data.get()));
                }
            } else if item_type == 3 {
                if let Some(data) = &item.data {
                    if let Some(inner) = extract_auth_data_from_raw(data.get()) {
                        auth_data_elem = Some(inner);
                    }
                }
            } else if item_type == 5 {
                return Err(ModemError::invalid_operation(
                    "HiChain peer rejected the PIN handshake start.",
                ));
            }
        }

        let peer_handshake_raw = peer_handshake_raw.ok_or_else(|| {
            ModemError::invalid_data("HiChain start response missing type=2 handshake payload.")
        })?;
        let auth_data = auth_data_elem.ok_or_else(|| {
            ModemError::invalid_data("HiChain start response missing type=3 authData payload.")
        })?;
        let ad = auth_data
            .as_object()
            .ok_or_else(|| ModemError::invalid_operation("authData must be a JSON object."))?;

        let ev = ad
            .get("event")
            .and_then(|v| v.as_i64())
            .map(|v| v as i32)
            .unwrap_or(-1);
        if ev != 2 {
            return Err(ModemError::invalid_operation(format!(
                "Expected EC-SPEKE event=2, got event={}.",
                ev
            )));
        }

        let auth_id_s = ad
            .get("authIdS")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ModemError::invalid_data("Missing authIdS."))?;
        let salt_hex = ad
            .get("salt")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ModemError::invalid_data("Missing salt."))?;
        let epk_s_hex = ad
            .get("epkS")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ModemError::invalid_data("Missing epkS."))?;
        let auth_id_peer = decode_hex(auth_id_s)?;
        let salt16 = decode_hex(salt_hex)?;
        let epk_peer = decode_hex(epk_s_hex)?;

        self.peer_protected_msg = append_nul(peer_handshake_raw.as_bytes());

        let psk = ascii_bytes(pin_code);
        let secret = hkdf_sha256(&psk, 32, &salt16, BASE_INFO_BYTES);
        let base_point = hash_to_point(&secret)?;

        let mut esk_self = match deterministic_esk32 {
            Some(key) => {
                if key.len() != 32 {
                    return Err(ModemError::argument(
                        "Deterministic ephemeral key must be 32 bytes.",
                        "deterministicEsk32",
                    ));
                }
                key.to_vec()
            }
            None => random_bytes(32),
        };
        esk_self[31] &= 0xF8;
        esk_self[0] &= 0x7F;
        esk_self[0] |= 0x40;

        let epk_self = x25519_scalar_mult(&esk_self, &base_point, false, true)?;
        let p_point = x25519_scalar_mult(&esk_self, &epk_peer, false, true)?;

        let sid_self = sha256(&concat(&[&self.auth_id_self, &epk_self]));
        let sid_peer = sha256(&concat(&[&auth_id_peer, &epk_peer]));
        let cmp = compare_unsigned(&sid_self, &sid_peer);
        let sid = if cmp >= 0 {
            concat(&[&sid_self, &sid_peer])
        } else {
            concat(&[&sid_peer, &sid_self])
        };

        let shared_secret = sha256(&concat(&[&sid, &p_point, SHARED_SECRET_INFO_BYTES]));
        let kcf_data_c = sha256(&concat(&[
            &[0x04],
            &epk_self,
            &epk_peer,
            &shared_secret,
            &base_point,
            &self.self_protected_msg,
            &self.peer_protected_msg,
        ]));
        self.expected_kcf_data_s = sha256(&concat(&[
            &[0x03],
            &epk_self,
            &epk_peer,
            &shared_secret,
            &base_point,
            &self.peer_protected_msg,
            &self.self_protected_msg,
        ]));

        self.session_key = hkdf_sha256(&shared_secret, 32, &salt16, SESSION_KEY_INFO_BYTES);

        let auth_data_json = json_object(vec![
            ("event", JsonValue::Int(3)),
            ("epkC", JsonValue::Str(to_lower_hex(&epk_self))),
            ("kcfDataC", JsonValue::Str(to_lower_hex(&kcf_data_c))),
        ]);
        let data_json = json_object(vec![
            ("protocol", JsonValue::Int(1)),
            ("authData", JsonValue::Raw(auth_data_json)),
        ]);
        let item_json = json_object(vec![
            ("type", JsonValue::Int(3)),
            ("data", JsonValue::Raw(data_json)),
        ]);

        Ok(json_object(vec![
            ("requestId", JsonValue::Str(self.request_id_str.clone())),
            (
                "appId",
                JsonValue::Str("ohos.distributedhardware.devicemanager".to_string()),
            ),
            ("msg", JsonValue::Array(vec![JsonValue::Raw(item_json)])),
        ]))
    }

    /// Verifies the peer's `MSG_TYPE 131` payload and returns the derived
    /// 32-byte session key.
    pub fn verify_server_finish(
        &self,
        server_finish_json: &str,
        require_exact_kcf_match: bool,
    ) -> Result<Vec<u8>, ModemError> {
        if server_finish_json.trim().is_empty() {
            return Err(ModemError::argument(
                "Value cannot be null or whitespace.",
                "serverFinishJson",
            ));
        }

        let trimmed = server_finish_json.trim_end_matches('\0');
        let envelope = parse_envelope(trimmed, "HiChain finish response missing 'msg' array.")?;
        let msg_arr = envelope.msg.unwrap_or_default();

        let mut kcf_s_hex: Option<String> = None;
        for item in &msg_arr {
            let Some(item_type) = item.item_type else {
                continue;
            };
            if item_type == 5 {
                return Err(ModemError::invalid_operation(
                    "HiChain peer rejected PIN verification.",
                ));
            }
            if item_type == 3 {
                if let Some(data) = &item.data {
                    if let Some(auth_data) = extract_auth_data_from_raw(data.get()) {
                        if let Some(ad) = auth_data.as_object() {
                            if let Some(kcf_elem) = ad.get("kcfDataS") {
                                kcf_s_hex = kcf_elem.as_str().map(|s| s.to_string());
                            } else if let Some(err_elem) = ad.get("errCode") {
                                let err_code = err_elem.as_i64().unwrap_or(0);
                                return Err(ModemError::invalid_operation(format!(
                                    "HiChain EC-SPEKE failed (errCode={}).",
                                    err_code
                                )));
                            }
                        }
                    }
                }
            }
        }

        let kcf_s_hex = match kcf_s_hex {
            Some(value) if !value.trim().is_empty() => value,
            _ => {
                return Err(ModemError::invalid_data(
                    "HiChain finish response missing kcfDataS.",
                ))
            }
        };

        if require_exact_kcf_match {
            let actual_bytes = decode_hex(&kcf_s_hex)?;
            if !constant_time_equals(&actual_bytes, &self.expected_kcf_data_s) {
                return Err(ModemError::crypto("HiChain server KCF proof mismatch."));
            }
        }

        Ok(self.session_key.clone())
    }

    /// Concatenates multiple byte slices.
    pub fn concat(arrays: &[&[u8]]) -> Vec<u8> {
        concat(arrays)
    }

    /// Formats bytes as lowercase hex.
    pub fn to_lower_hex(data: &[u8]) -> String {
        to_lower_hex(data)
    }

    /// Exposed for parity with C#'s `CompareUnsignedBigEndian` helper.
    pub fn compare_unsigned_big_endian(a: &[u8], b: &[u8]) -> i32 {
        compare_unsigned(a, b)
    }
}

fn ascii_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for unit in text.encode_utf16() {
        if unit < 0x80 {
            out.push(unit as u8);
        } else {
            out.push(b'?');
        }
    }
    out
}

fn concat(arrays: &[&[u8]]) -> Vec<u8> {
    let total: usize = arrays.iter().map(|a| a.len()).sum();
    let mut result = Vec::with_capacity(total);
    for array in arrays {
        result.extend_from_slice(array);
    }
    result
}

fn to_lower_hex(data: &[u8]) -> String {
    hex_lower(data)
}

fn compare_unsigned(a: &[u8], b: &[u8]) -> i32 {
    let len = a.len().min(b.len());
    for i in 0..len {
        let diff = a[i] as i32 - b[i] as i32;
        if diff != 0 {
            return diff;
        }
    }
    (a.len() as i64 - b.len() as i64).signum() as i32
}

fn append_nul(data: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(data.len() + 1);
    result.extend_from_slice(data);
    result.push(0);
    result
}

fn constant_time_equals(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// DeviceManager AES-256-GCM message cipher and ZLib helpers for bind data sync.
pub struct DmCryptoMgr;

impl DmCryptoMgr {
    pub const IV_LENGTH: usize = 12;
    pub const TAG_LENGTH: usize = 16;

    pub fn encrypt_message(key32: &[u8], plain_text: &str) -> Result<String, ModemError> {
        if key32.len() != 32 {
            return Err(ModemError::argument("Key must be 32 bytes.", "key32"));
        }

        let plain = plain_text.as_bytes();
        let iv = random_bytes(Self::IV_LENGTH);
        let (ciphertext, tag) = aes_gcm_encrypt(key32, &iv, plain)?;
        let mut output = Vec::with_capacity(Self::IV_LENGTH + plain.len() + Self::TAG_LENGTH);
        output.extend_from_slice(&iv);
        output.extend_from_slice(&ciphertext);
        output.extend_from_slice(&tag);
        Ok(hex_lower(&output))
    }

    pub fn decrypt_message(key32: &[u8], hex_cipher: &str) -> Result<String, ModemError> {
        if hex_cipher.trim().is_empty() {
            return Err(ModemError::argument(
                "Value cannot be null or whitespace.",
                "hexCipher",
            ));
        }
        if key32.len() != 32 {
            return Err(ModemError::argument("Key must be 32 bytes.", "key32"));
        }

        let raw = decode_hex(hex_cipher)?;
        if raw.len() < Self::IV_LENGTH + Self::TAG_LENGTH {
            return Err(ModemError::invalid_data(format!(
                "Ciphertext too short: {}",
                raw.len()
            )));
        }

        let cipher_len = raw.len() - Self::IV_LENGTH - Self::TAG_LENGTH;
        let iv = &raw[..Self::IV_LENGTH];
        let ciphertext = &raw[Self::IV_LENGTH..Self::IV_LENGTH + cipher_len];
        let tag = &raw[Self::IV_LENGTH + cipher_len..];
        let plain = aes_gcm_decrypt(key32, iv, ciphertext, tag)?;
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }

    pub fn zlib_compress(data: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).expect("writing to Vec cannot fail");
        encoder.finish().expect("writing to Vec cannot fail")
    }

    pub fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>, ModemError> {
        let mut decoder = ZlibDecoder::new(data);
        let mut output = Vec::new();
        decoder
            .read_to_end(&mut output)
            .map_err(|e| ModemError::invalid_data(e.to_string()))?;
        Ok(output)
    }
}

/// DeviceManager identity hashing and normalized LNN session key derivation.
pub struct DmHash;

impl DmHash {
    pub fn get_udid_hash(udid: &str) -> String {
        let hash = sha256(udid.as_bytes());
        hex_lower(&hash[..8])
    }

    pub fn get_account_id_hash16(account_id: &str) -> String {
        let hash = sha256(account_id.as_bytes());
        hex_lower(&hash[..16])
    }

    pub fn get_token_id_hash(token_id_text: &str) -> String {
        let hash = sha256(token_id_text.as_bytes());
        hex_lower(&hash[..16])
    }

    /// Computes the 32-byte normalized LNN session key: ASCII bytes of the
    /// first 32 lowercase hex characters of
    /// `SHA256(pinSessionKey || UTF8(localLnnCredId + peerLnnCredId))`.
    pub fn derive_normalized_lnn_key(
        pin_session_key: &[u8],
        local_lnn_cred_id: &str,
        peer_lnn_cred_id: &str,
    ) -> Result<Vec<u8>, ModemError> {
        if local_lnn_cred_id.is_empty() {
            return Err(ModemError::argument(
                "Value cannot be null or empty.",
                "localLnnCredId",
            ));
        }
        if peer_lnn_cred_id.is_empty() {
            return Err(ModemError::argument(
                "Value cannot be null or empty.",
                "peerLnnCredId",
            ));
        }

        let cred_bytes = format!("{}{}", local_lnn_cred_id, peer_lnn_cred_id);
        let hash = sha256(&concat(&[pin_session_key, cred_bytes.as_bytes()]));
        let lower_hex = hex_lower(&hash);
        Ok(lower_hex[..32].as_bytes().to_vec())
    }
}

/// SoftBus AES-256-GCM framing helpers (key-indexed and raw formats).
pub struct SoftBusModemCrypto;

impl SoftBusModemCrypto {
    pub const KEY_INDEX_LENGTH: usize = 4;
    pub const IV_LENGTH: usize = 12;
    pub const TAG_LENGTH: usize = 16;

    /// Encrypts using `[4B keyIndex LE][12B IV (first 4B = keyIndex LE)][cipher][16B GCM tag]`.
    pub fn encrypt_with_key_index(
        session_key32: &[u8],
        key_index: i32,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ModemError> {
        if session_key32.len() != 32 {
            return Err(ModemError::argument(
                "Session key must be 32 bytes.",
                "sessionKey32",
            ));
        }

        let mut iv = random_bytes(Self::IV_LENGTH);
        iv[0..4].copy_from_slice(&key_index.to_le_bytes());

        let (ciphertext, tag) = aes_gcm_encrypt(session_key32, &iv, plaintext)?;
        let mut output = Vec::with_capacity(
            Self::KEY_INDEX_LENGTH + Self::IV_LENGTH + plaintext.len() + Self::TAG_LENGTH,
        );
        output.extend_from_slice(&key_index.to_le_bytes());
        output.extend_from_slice(&iv);
        output.extend_from_slice(&ciphertext);
        output.extend_from_slice(&tag);
        Ok(output)
    }

    /// Decrypts a payload produced by [`Self::encrypt_with_key_index`].
    pub fn decrypt_with_key_index(
        session_key32: &[u8],
        encrypted: &[u8],
    ) -> Result<(Vec<u8>, i32), ModemError> {
        if session_key32.len() != 32 {
            return Err(ModemError::argument(
                "Session key must be 32 bytes.",
                "sessionKey32",
            ));
        }
        if encrypted.len() < Self::KEY_INDEX_LENGTH + Self::IV_LENGTH + Self::TAG_LENGTH {
            return Err(ModemError::invalid_data(format!(
                "SoftBus encrypted payload too short: {}",
                encrypted.len()
            )));
        }

        let key_index = i32::from_le_bytes(encrypted[0..4].try_into().unwrap());
        let iv = &encrypted[Self::KEY_INDEX_LENGTH..Self::KEY_INDEX_LENGTH + Self::IV_LENGTH];
        let cipher_len = encrypted.len()
            - Self::KEY_INDEX_LENGTH
            - Self::IV_LENGTH
            - Self::TAG_LENGTH;
        let cipher_start = Self::KEY_INDEX_LENGTH + Self::IV_LENGTH;
        let ciphertext = &encrypted[cipher_start..cipher_start + cipher_len];
        let tag = &encrypted[cipher_start + cipher_len..];
        let plain = aes_gcm_decrypt(session_key32, iv, ciphertext, tag)?;
        Ok((plain, key_index))
    }

    /// Encrypts using `[12B random IV][cipher][16B GCM tag]`.
    pub fn encrypt_raw_aes_gcm(key32: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, ModemError> {
        if key32.len() != 32 {
            return Err(ModemError::argument("Key must be 32 bytes.", "key32"));
        }

        let iv = random_bytes(Self::IV_LENGTH);
        let (ciphertext, tag) = aes_gcm_encrypt(key32, &iv, plaintext)?;
        let mut output = Vec::with_capacity(Self::IV_LENGTH + plaintext.len() + Self::TAG_LENGTH);
        output.extend_from_slice(&iv);
        output.extend_from_slice(&ciphertext);
        output.extend_from_slice(&tag);
        Ok(output)
    }

    /// Decrypts a payload produced by [`Self::encrypt_raw_aes_gcm`].
    pub fn decrypt_raw_aes_gcm(key32: &[u8], encrypted: &[u8]) -> Result<Vec<u8>, ModemError> {
        if key32.len() != 32 {
            return Err(ModemError::argument("Key must be 32 bytes.", "key32"));
        }
        if encrypted.len() < Self::IV_LENGTH + Self::TAG_LENGTH {
            return Err(ModemError::invalid_data(format!(
                "Raw AES-GCM payload too short: {}",
                encrypted.len()
            )));
        }

        let cipher_len = encrypted.len() - Self::IV_LENGTH - Self::TAG_LENGTH;
        let iv = &encrypted[..Self::IV_LENGTH];
        let ciphertext = &encrypted[Self::IV_LENGTH..Self::IV_LENGTH + cipher_len];
        let tag = &encrypted[Self::IV_LENGTH + cipher_len..];
        aes_gcm_decrypt(key32, iv, ciphertext, tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn append_nul_vec(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 1);
        out.extend_from_slice(data);
        out.push(0);
        out
    }

    #[test]
    fn ec_speke_pin_auth_round_trip_derives_matching_session_key() {
        const PIN: &str = "482917";
        let mut client = HiChainPinClient::new();
        let start_json = client.build_start_packet(123456);

        let start_env: HiChainEnvelope =
            serde_json::from_str(&start_json).expect("valid start packet");
        let msg_arr = start_env.msg.unwrap();
        let client_hs = compact_json_preserve_order(msg_arr[0].data.as_ref().unwrap().get());
        let client_prot = append_nul_vec(client_hs.as_bytes());
        let second_data: Value =
            serde_json::from_str(msg_arr[1].data.as_ref().unwrap().get()).unwrap();
        let auth_id_c_hex = second_data
            .get("authData")
            .unwrap()
            .get("authIdC")
            .unwrap()
            .as_str()
            .unwrap();
        let auth_id_c = decode_hex(auth_id_c_hex).unwrap();

        // Simulate server side using exact OpenHarmony EC-SPEKE formulas.
        let salt16 = random_bytes(16);
        let auth_id_s =
            b"22E94F42F7AD55EBAA37D7043F16C561257EE8E37C4B81E73A3FE2C972A8BF52".to_vec();
        let secret = hkdf_sha256(
            PIN.as_bytes(),
            32,
            &salt16,
            b"hichain_speke_base_info",
        );
        let base_point = hash_to_point(&secret).unwrap();
        let mut esk_s = random_bytes(32);
        esk_s[31] &= 0xF8;
        esk_s[0] &= 0x7F;
        esk_s[0] |= 0x40;
        let epk_s = x25519_scalar_mult(&esk_s, &base_point, false, true).unwrap();

        let server_hs_json =
            "{\"vr\":\"2.0.0\",\"type\":0,\"ability\":[{\"protocol\":1,\"tdCmds\":[]}],\"spCmds\":[]}";
        let server_prot = append_nul_vec(server_hs_json.as_bytes());
        let server_start = format!(
            "{{\"requestId\":\"123456\",\"appId\":\"ohos.distributedhardware.devicemanager\",\"msg\":[{{\"type\":2,\"data\":{}}},{{\"type\":3,\"data\":{{\"protocol\":1,\"authData\":{{\"event\":2,\"salt\":\"{}\",\"authIdS\":\"{}\",\"epkS\":\"{}\"}}}}}}]}}",
            server_hs_json,
            to_lower_hex(&salt16),
            to_lower_hex(&auth_id_s),
            to_lower_hex(&epk_s)
        );

        let finish_req = client
            .process_server_start_and_build_finish(&server_start, PIN, None)
            .unwrap();
        let finish_env: HiChainEnvelope =
            serde_json::from_str(&finish_req).expect("valid finish packet");
        let finish_msg = finish_env.msg.unwrap();
        let finish_data: Value =
            serde_json::from_str(finish_msg[0].data.as_ref().unwrap().get()).unwrap();
        let ad_c = finish_data.get("authData").unwrap();
        let epk_c = decode_hex(ad_c.get("epkC").unwrap().as_str().unwrap()).unwrap();
        let kcf_c = decode_hex(ad_c.get("kcfDataC").unwrap().as_str().unwrap()).unwrap();

        let p_point_s = x25519_scalar_mult(&esk_s, &epk_c, false, true).unwrap();
        let sid_c = sha256(&concat(&[&auth_id_c, &epk_c]));
        let sid_s = sha256(&concat(&[&auth_id_s, &epk_s]));
        let cmp = compare_unsigned(&sid_c, &sid_s);
        let sid = if cmp >= 0 {
            concat(&[&sid_c, &sid_s])
        } else {
            concat(&[&sid_s, &sid_c])
        };
        let shared_s = sha256(&concat(&[
            &sid,
            &p_point_s,
            b"hichain_speke_shared_secret_info",
        ]));
        let expected_kcf_c = sha256(&concat(&[
            &[0x04],
            &epk_c,
            &epk_s,
            &shared_s,
            &base_point,
            &client_prot,
            &server_prot,
        ]));
        assert_eq!(expected_kcf_c, kcf_c, "kcfDataC proof must match simulated server");

        let kcf_s = sha256(&concat(&[
            &[0x03],
            &epk_c,
            &epk_s,
            &shared_s,
            &base_point,
            &server_prot,
            &client_prot,
        ]));
        let server_finish = format!(
            "{{\"requestId\":\"123456\",\"appId\":\"ohos.distributedhardware.devicemanager\",\"msg\":[{{\"type\":3,\"data\":{{\"protocol\":1,\"authData\":{{\"event\":4,\"kcfDataS\":\"{}\"}}}}}}]}}",
            to_lower_hex(&kcf_s)
        );

        let client_key = client.verify_server_finish(&server_finish, true).unwrap();
        let server_key = hkdf_sha256(
            &shared_s,
            32,
            &salt16,
            b"hichain_speke_sessionkey_info",
        );
        assert_eq!(
            server_key, client_key,
            "derived EC-SPEKE session key must match"
        );
    }

    #[test]
    fn ed25519_agreement_symmetric_shared_secret() {
        let (priv_a, pub_a) = generate_ed25519_agreement_key_pair().unwrap();
        let (priv_b, pub_b) = generate_ed25519_agreement_key_pair().unwrap();

        let shared_ab = ed25519_agree_shared_secret(&priv_a, &pub_b).unwrap();
        let shared_ba = ed25519_agree_shared_secret(&priv_b, &pub_a).unwrap();

        assert_eq!(shared_ab.len(), 32, "shared secret length");
        assert!(!shared_ab.iter().all(|&b| b == 0), "shared secret must be nonzero");
        assert_eq!(shared_ab, shared_ba, "Ed25519 agreement must be symmetric");
    }

    #[test]
    fn softbus_modem_crypto_key_index_and_raw_aes_gcm_round_trip() {
        let key = random_bytes(32);
        let payload = b"{\"CODE\":3,\"P2P_IP\":\"192.168.137.1\"}";

        let enc_indexed =
            SoftBusModemCrypto::encrypt_with_key_index(&key, 608105234, payload).unwrap();
        let (dec_indexed, decoded_index) =
            SoftBusModemCrypto::decrypt_with_key_index(&key, &enc_indexed).unwrap();
        assert_eq!(decoded_index, 608105234, "decoded keyIndex");
        assert_eq!(dec_indexed, payload, "key-indexed AES-GCM round-trip");

        let enc_raw = SoftBusModemCrypto::encrypt_raw_aes_gcm(&key, b"true").unwrap();
        let dec_raw = SoftBusModemCrypto::decrypt_raw_aes_gcm(&key, &enc_raw).unwrap();
        assert_eq!(dec_raw, b"true", "raw AES-GCM round-trip");

        let dm_enc = DmCryptoMgr::encrypt_message(&key, "hello-dm").unwrap();
        assert_eq!(
            DmCryptoMgr::decrypt_message(&key, &dm_enc).unwrap(),
            "hello-dm",
            "DM AES-GCM round-trip"
        );

        let z = DmCryptoMgr::zlib_compress(payload);
        assert_eq!(
            DmCryptoMgr::zlib_decompress(&z).unwrap(),
            payload,
            "ZLib round-trip"
        );
    }

}
