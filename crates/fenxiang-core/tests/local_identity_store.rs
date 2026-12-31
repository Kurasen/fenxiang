mod common;

use common::{hex, TempDir};
use fenxiang_core::identity::LocalIdentityStore;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::path::Path;

#[test]
fn identity_first_run_generates_rsa3072_and_persists() {
    let temp = TempDir::new();
    let identity = LocalIdentityStore::load_or_create(Some(&temp.path())).unwrap();
    assert!(Path::new(identity.private_path()).exists());
    assert!(Path::new(identity.public_path()).exists());
    assert!(!identity.private_pkcs8().is_empty());
    assert!(!identity.public_spki().is_empty());

    let rsa = RsaPrivateKey::from_pkcs8_der(&identity.private_pkcs8()).unwrap();
    assert_eq!(3072, rsa.n().bits());

    assert_eq!(64, identity.public_key_sha256_hex().len());
    assert_eq!(
        identity.public_key_sha256_hex(),
        identity.public_key_sha256_hex().to_lowercase()
    );
    let digest = Sha256::digest(&identity.public_spki());
    assert_eq!(hex(&digest), identity.public_key_sha256_hex());
}

#[test]
fn identity_second_load_is_consistent_and_matches_pair() {
    let temp = TempDir::new();
    let first = LocalIdentityStore::load_or_create(Some(&temp.path())).unwrap();
    let second = LocalIdentityStore::load_or_create(Some(&temp.path())).unwrap();
    assert_eq!(first.private_pkcs8(), second.private_pkcs8());
    assert_eq!(first.public_spki(), second.public_spki());
    assert_eq!(first.public_key_sha256_hex(), second.public_key_sha256_hex());

    let rsa = RsaPrivateKey::from_pkcs8_der(&first.private_pkcs8()).unwrap();
    let public = RsaPublicKey::from(&rsa);
    use rsa::pkcs8::EncodePublicKey;
    let derived = public.to_public_key_der().unwrap();
    assert_eq!(first.public_spki(), derived.as_bytes());
}

#[test]
fn identity_to_string_does_not_leak_private_bytes() {
    let temp = TempDir::new();
    let identity = LocalIdentityStore::load_or_create(Some(&temp.path())).unwrap();
    let text = identity.to_string();
    let private_hex = hex(&identity.private_pkcs8()).to_uppercase();
    assert!(!text.to_uppercase().contains(&private_hex));
    assert!(text.contains(identity.public_key_sha256_hex()));
}
