use crate::config::{move_overwrite, try_delete};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const KEY_SIZE_BITS: usize = 3072;
const PRIVATE_FILE_NAME: &str = "device-private.pkcs8.der";
const PUBLIC_FILE_NAME: &str = "device-public.spki.der";

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("{0}")]
    Cryptographic(String),
    #[error("{0}")]
    Io(String),
}

impl From<std::io::Error> for IdentityError {
    fn from(e: std::io::Error) -> Self {
        IdentityError::Io(e.to_string())
    }
}

/// Manages the persistent RSA-3072 device identity stored under
/// `<appDataDir>/keys/`.
pub struct LocalIdentityStore {
    app_data_dir: String,
    keys_dir: String,
    private_path: String,
    public_path: String,
    private_pkcs8: Vec<u8>,
    public_spki: Vec<u8>,
    public_key_sha256_hex: String,
}

impl LocalIdentityStore {
    pub fn app_data_dir(&self) -> &str {
        &self.app_data_dir
    }

    pub fn keys_dir(&self) -> &str {
        &self.keys_dir
    }

    pub fn private_path(&self) -> &str {
        &self.private_path
    }

    pub fn public_path(&self) -> &str {
        &self.public_path
    }

    pub fn private_pkcs8(&self) -> Vec<u8> {
        self.private_pkcs8.clone()
    }

    pub fn public_spki(&self) -> Vec<u8> {
        self.public_spki.clone()
    }

    pub fn public_key_sha256_hex(&self) -> &str {
        &self.public_key_sha256_hex
    }

    /// Default application data directory: `%LOCALAPPDATA%\Fenxiang`.
    pub fn default_app_data_dir() -> String {
        let local = env::var("LOCALAPPDATA").unwrap_or_default();
        Path::new(&local)
            .join("Fenxiang")
            .to_string_lossy()
            .into_owned()
    }

    /// Loads the persistent identity, generating and persisting a fresh
    /// RSA-3072 pair on first run.
    pub fn load_or_create(app_data_dir: Option<&str>) -> Result<Self, IdentityError> {
        let dir = match app_data_dir {
            Some(v) if !v.trim().is_empty() => v.to_string(),
            _ => Self::default_app_data_dir(),
        };
        let keys_dir = Path::new(&dir).join("keys");
        let private_path = keys_dir.join(PRIVATE_FILE_NAME);
        let public_path = keys_dir.join(PUBLIC_FILE_NAME);
        fs::create_dir_all(&keys_dir)?;

        let has_private = private_path.exists();
        let has_public = public_path.exists();

        if has_private && has_public {
            let existing_private = fs::read(&private_path)?;
            let existing_public = fs::read(&public_path)?;
            validate_pair(&existing_private, &existing_public)?;
            return Ok(Self::new(
                dir,
                existing_private,
                existing_public,
            ));
        }

        let mut rng = rand::rngs::OsRng;
        let private_key = RsaPrivateKey::new(&mut rng, KEY_SIZE_BITS)
            .map_err(|e| IdentityError::Cryptographic(e.to_string()))?;
        let new_private = private_key
            .to_pkcs8_der()
            .map_err(|e| IdentityError::Cryptographic(e.to_string()))?
            .as_bytes()
            .to_vec();
        let public_key = RsaPublicKey::from(&private_key);
        let new_public = public_key
            .to_public_key_der()
            .map_err(|e| IdentityError::Cryptographic(e.to_string()))?
            .as_bytes()
            .to_vec();

        validate_pair(&new_private, &new_public)?;

        write_atomic(&private_path, &new_private)?;
        write_atomic(&public_path, &new_public)?;
        Ok(Self::new(dir, new_private, new_public))
    }

    fn new(app_data_dir: String, private_pkcs8: Vec<u8>, public_spki: Vec<u8>) -> Self {
        let keys_dir = Path::new(&app_data_dir).join("keys");
        let private_path = keys_dir.join(PRIVATE_FILE_NAME);
        let public_path = keys_dir.join(PUBLIC_FILE_NAME);
        let digest = Sha256::digest(&public_spki);
        let public_key_sha256_hex = hex_lower(&digest);
        Self {
            app_data_dir,
            keys_dir: keys_dir.to_string_lossy().into_owned(),
            private_path: private_path.to_string_lossy().into_owned(),
            public_path: public_path.to_string_lossy().into_owned(),
            private_pkcs8,
            public_spki,
            public_key_sha256_hex,
        }
    }
}

impl std::fmt::Display for LocalIdentityStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "LocalIdentityStore(keysDir={}, publicKeySha256={})",
            self.keys_dir, self.public_key_sha256_hex
        )
    }
}

fn validate_pair(private_pkcs8: &[u8], public_spki: &[u8]) -> Result<(), IdentityError> {
    let rsa = RsaPrivateKey::from_pkcs8_der(private_pkcs8)
        .map_err(|e| IdentityError::Cryptographic(e.to_string()))?;
    let bits = rsa.n().bits();
    if bits != KEY_SIZE_BITS {
        return Err(IdentityError::Cryptographic(format!(
            "Stored RSA key is {} bits, expected {}.",
            bits, KEY_SIZE_BITS
        )));
    }
    let derived_public = RsaPublicKey::from(&rsa)
        .to_public_key_der()
        .map_err(|e| IdentityError::Cryptographic(e.to_string()))?
        .as_bytes()
        .to_vec();
    if !constant_time_eq(&derived_public, public_spki) {
        return Err(IdentityError::Cryptographic(
            "Stored private and public device keys do not match.".to_string(),
        ));
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_atomic(path: &Path, content: &[u8]) -> Result<(), IdentityError> {
    let temp = PathBuf::from(format!(
        "{}.tmp-{}",
        path.to_string_lossy(),
        random_hex(16)
    ));
    let temp_str = temp.to_string_lossy().into_owned();
    let path_str = path.to_string_lossy().into_owned();
    let result = (|| -> Result<(), IdentityError> {
        fs::write(&temp, content)?;
        move_overwrite(&temp_str, &path_str)?;
        Ok(())
    })();
    let _ = try_delete(&temp_str);
    result
}

fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex_lower(&buf)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
