use crate::protocol::{ProtocolError, ProtocolResult};
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePublicKey};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BigUint, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const RSA_PKCS1_OAEP_PADDING: i32 = 4;

const ALLOWED_MODULUS_BITS: [usize; 2] = [2048, 3072];
const ALLOWED_PLAINTEXT_LENGTHS: [usize; 2] = [16, 48];

const BEGIN_PRIVATE_KEY_MARKER: &str = concat!("-----BEGIN ", "PRIVATE KEY-----");
const END_PRIVATE_KEY_MARKER: &str = concat!("-----END ", "PRIVATE KEY-----");

fn empty_label_hash() -> [u8; 32] {
    let digest = Sha256::digest([]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ascii_from_ascii_bytes(bytes: &[u8]) -> String {
    // Encoding.ASCII replaces every non-ASCII byte with '?'.
    let mapped: Vec<u8> = bytes.iter().map(|&b| if b <= 0x7f { b } else { b'?' }).collect();
    String::from_utf8_lossy(&mapped).into_owned()
}

/// Imports a PKCS#8 private key from DER or unencrypted PEM.
pub fn import_private_key(private_pkcs8: &[u8]) -> ProtocolResult<RsaPrivateKey> {
    if private_pkcs8.is_empty() || private_pkcs8.len() > 16384 {
        return Err(ProtocolError::ccmp(
            "Private-key encoding length is outside bounds",
        ));
    }

    if private_pkcs8.starts_with(b"-----BEGIN ") {
        let pem = ascii_from_ascii_bytes(private_pkcs8);
        if !pem.contains(BEGIN_PRIVATE_KEY_MARKER)
            || !pem.contains(END_PRIVATE_KEY_MARKER)
            || pem.contains("ENCRYPTED")
        {
            return Err(ProtocolError::ccmp(
                "Private key must be unencrypted PKCS#8 PEM or DER",
            ));
        }
        RsaPrivateKey::from_pkcs8_pem(&pem)
            .map_err(|e| ProtocolError::crypto(format!("private key import failed: {}", e)))
    } else {
        RsaPrivateKey::from_pkcs8_der(private_pkcs8)
            .map_err(|e| ProtocolError::crypto(format!("private key import failed: {}", e)))
    }
}

/// Imports a DER SubjectPublicKeyInfo RSA public key.
pub fn import_public_key(public_spki: &[u8]) -> ProtocolResult<RsaPublicKey> {
    if public_spki.is_empty() || public_spki.len() > 1024 {
        return Err(ProtocolError::ccmp(
            "Public SPKI DER length is outside bounds",
        ));
    }
    RsaPublicKey::from_public_key_der(public_spki)
        .map_err(|e| ProtocolError::crypto(format!("public key import failed: {}", e)))
}

fn validate_public_parts(key: &RsaPublicKey) -> ProtocolResult<usize> {
    let bits = key.n().bits();
    if !ALLOWED_MODULUS_BITS.contains(&bits) {
        return Err(ProtocolError::ccmp(
            "RSA modulus must be 2048 or 3072 bits",
        ));
    }
    if key.e() != &BigUint::from(65537u32) {
        return Err(ProtocolError::ccmp("RSA public exponent must be 65537"));
    }
    Ok(key.size())
}

fn validate_private_key(key: &RsaPrivateKey) -> ProtocolResult<usize> {
    let bits = key.n().bits();
    if !ALLOWED_MODULUS_BITS.contains(&bits) {
        return Err(ProtocolError::ccmp(
            "RSA modulus must be 2048 or 3072 bits",
        ));
    }
    if key.e() != &BigUint::from(65537u32) {
        return Err(ProtocolError::ccmp("RSA public exponent must be 65537"));
    }
    if key.d() == &BigUint::from(0u32) {
        return Err(ProtocolError::ccmp("Private PKCS#8 key is required"));
    }
    Ok(key.size())
}

pub fn validate_public_spki(public_spki: &[u8]) -> ProtocolResult<usize> {
    let key = import_public_key(public_spki)?;
    let modulus_bytes = validate_public_parts(&key)?;
    let canonical = key
        .to_public_key_der()
        .map_err(|e| ProtocolError::crypto(e.to_string()))?;
    if canonical.as_bytes() != public_spki {
        return Err(ProtocolError::ccmp("Public SPKI is not canonical DER"));
    }
    Ok(modulus_bytes)
}

/// Alias used by handshake state machines.
pub fn validate_spki(public_spki: &[u8]) -> ProtocolResult<usize> {
    validate_public_spki(public_spki)
}

/// Derives the DER SubjectPublicKeyInfo from a PKCS#8 private key.
pub fn public_spki_from_private(private_pkcs8: &[u8]) -> ProtocolResult<Vec<u8>> {
    let key = import_private_key(private_pkcs8)?;
    validate_private_key(&key)?;
    let public = RsaPublicKey::from(&key);
    let doc = public
        .to_public_key_der()
        .map_err(|e| ProtocolError::crypto(e.to_string()))?;
    Ok(doc.as_bytes().to_vec())
}

/// Encrypts exactly 16 or 48 bytes with RSA-OAEP SHA-256 / MGF1-SHA-1.
pub fn rsa_encrypt(public_spki: &[u8], plaintext: &[u8]) -> ProtocolResult<Vec<u8>> {
    if !ALLOWED_PLAINTEXT_LENGTHS.contains(&plaintext.len()) {
        return Err(ProtocolError::ccmp(
            "RSA plaintext must be exactly 16 or 48 bytes",
        ));
    }

    let key = import_public_key(public_spki)?;
    let modulus_bytes = validate_public_parts(&key)?;
    let em = oaep_encode(plaintext, modulus_bytes)?;
    raw_encrypt(key.n(), key.e(), &em, modulus_bytes)
}

/// Decrypts a modulus-sized ciphertext to exactly 16 or 48 expected bytes.
pub fn rsa_decrypt(
    private_pkcs8: &[u8],
    ciphertext: &[u8],
    expected_plaintext_length: usize,
) -> ProtocolResult<Vec<u8>> {
    if !ALLOWED_PLAINTEXT_LENGTHS.contains(&expected_plaintext_length) {
        return Err(ProtocolError::ccmp(
            "Expected plaintext length must be exactly 16 or 48 bytes",
        ));
    }

    let key = import_private_key(private_pkcs8)?;
    let modulus_bytes = validate_private_key(&key)?;
    if ciphertext.len() != modulus_bytes {
        return Err(ProtocolError::ccmp(
            "Ciphertext length must equal the RSA modulus byte length",
        ));
    }
    let em = raw_decrypt(key.n(), key.d(), ciphertext, modulus_bytes)?;
    oaep_decode(&em, expected_plaintext_length)
}

fn from_big_endian(value: &[u8]) -> BigUint {
    BigUint::from_bytes_be(value)
}

fn to_fixed_length(value: &BigUint, length: usize) -> ProtocolResult<Vec<u8>> {
    let raw = value.to_bytes_be();
    if raw.len() == length {
        return Ok(raw);
    }
    if raw.len() < length {
        let mut padded = vec![0u8; length];
        padded[length - raw.len()..].copy_from_slice(&raw);
        return Ok(padded);
    }
    let offset = raw.len() - length;
    for &b in &raw[..offset] {
        if b != 0 {
            return Err(ProtocolError::ccmp("RSA value does not fit the modulus size"));
        }
    }
    Ok(raw[offset..].to_vec())
}

fn raw_encrypt(
    modulus: &BigUint,
    exponent: &BigUint,
    em: &[u8],
    modulus_bytes: usize,
) -> ProtocolResult<Vec<u8>> {
    let message = from_big_endian(em);
    let ciphertext = message.modpow(exponent, modulus);
    to_fixed_length(&ciphertext, modulus_bytes)
}

fn raw_decrypt(
    modulus: &BigUint,
    private_exponent: &BigUint,
    ciphertext: &[u8],
    modulus_bytes: usize,
) -> ProtocolResult<Vec<u8>> {
    let cipher = from_big_endian(ciphertext);
    let message = cipher.modpow(private_exponent, modulus);
    to_fixed_length(&message, modulus_bytes)
}

fn oaep_encode(message: &[u8], modulus_bytes: usize) -> ProtocolResult<Vec<u8>> {
    const HASH_LENGTH: usize = 32;
    let db_length = modulus_bytes - HASH_LENGTH - 1;
    if message.len() > db_length - HASH_LENGTH - 1 {
        return Err(ProtocolError::ccmp("RSA-OAEP plaintext is too long"));
    }

    let mut db = vec![0u8; db_length];
    db[..HASH_LENGTH].copy_from_slice(&empty_label_hash());
    let ps_length = db_length - HASH_LENGTH - message.len() - 1;
    db[HASH_LENGTH + ps_length] = 0x01;
    db[HASH_LENGTH + ps_length + 1..].copy_from_slice(message);

    let mut seed = [0u8; HASH_LENGTH];
    OsRng.fill_bytes(&mut seed);
    let db_mask = mgf1_sha1(&seed, db_length);
    let masked_db = xor(&db, &db_mask);
    let seed_mask = mgf1_sha1(&masked_db, HASH_LENGTH);
    let masked_seed = xor(&seed, &seed_mask);

    let mut em = vec![0u8; modulus_bytes];
    em[0] = 0;
    em[1..1 + HASH_LENGTH].copy_from_slice(&masked_seed);
    em[1 + HASH_LENGTH..].copy_from_slice(&masked_db);
    Ok(em)
}

fn oaep_decode(em: &[u8], expected_length: usize) -> ProtocolResult<Vec<u8>> {
    const HASH_LENGTH: usize = 32;
    if em.len() < 2 * HASH_LENGTH + 1 || em[0] != 0 {
        return Err(ProtocolError::ccmp("RSA-OAEP decryption failed"));
    }

    let masked_seed = &em[1..1 + HASH_LENGTH];
    let masked_db = &em[1 + HASH_LENGTH..];
    let seed_mask = mgf1_sha1(masked_db, HASH_LENGTH);
    let seed = xor(masked_seed, &seed_mask);
    let db_mask = mgf1_sha1(&seed, masked_db.len());
    let db = xor(masked_db, &db_mask);

    if db[..HASH_LENGTH] != empty_label_hash() {
        return Err(ProtocolError::ccmp("RSA-OAEP label hash mismatch"));
    }

    let mut index = HASH_LENGTH;
    while index < db.len() && db[index] == 0 {
        index += 1;
    }
    if index >= db.len() || db[index] != 0x01 {
        return Err(ProtocolError::ccmp("RSA-OAEP padding is invalid"));
    }

    let message = &db[index + 1..];
    if message.len() != expected_length {
        return Err(ProtocolError::ccmp(
            "Decrypted RSA plaintext length did not match expectation",
        ));
    }
    Ok(message.to_vec())
}

fn mgf1_sha1(seed: &[u8], length: usize) -> Vec<u8> {
    let mut result = vec![0u8; length];
    let mut offset = 0usize;
    let mut counter: u32 = 0;
    while offset < length {
        let mut input = Vec::with_capacity(seed.len() + 4);
        input.extend_from_slice(seed);
        input.push((counter >> 24) as u8);
        input.push((counter >> 16) as u8);
        input.push((counter >> 8) as u8);
        input.push(counter as u8);
        let digest = Sha1::digest(&input);
        let take = std::cmp::min(digest.len(), length - offset);
        result[offset..offset + take].copy_from_slice(&digest[..take]);
        offset += take;
        counter += 1;
    }
    result
}

fn xor(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; left.len()];
    for i in 0..left.len() {
        result[i] = left[i] ^ right[i];
    }
    result
}
