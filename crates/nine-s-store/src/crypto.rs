//! Cryptographic key derivation and encryption helpers.
//!
//! # Security Model
//!
//! Per PNIP-0005 and PNIP-0011:
//! - **Key derivation**: HKDF uses per-app random salt (not hard-coded)
//! - **Password KDF**: Argon2id with memory-hard parameters (64 MiB, 3 iterations)
//! - **Encryption**: AES-256-GCM with AAD binding ciphertext to context
//! - **Encoding**: Base64url-no-pad for binary fields (PNIP-0011 compliant)
//!
//! # PNIP-0011 Sealing Additions
//!
//! - `derive_kek()`: Derives Key Encryption Key for CEK wrapping
//! - `encrypt_with_nonce()`: Encrypts with pre-generated nonce (for challenge computation)
//! - `base64url_encode/decode()`: URL-safe base64 without padding

use nine_s_core::errors::{NineSError, NineSResult};

/// Derived 256-bit key material.
#[derive(Debug, Clone)]
pub struct DerivedKey(pub [u8; 32]);

/// Generates a cryptographically secure random salt (32 bytes for HKDF).
pub fn generate_salt() -> [u8; 32] {
    use rand::RngCore;
    let mut salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

/// Generates a 16-byte salt for Argon2id.
pub fn generate_argon2_salt() -> [u8; 16] {
    use rand::RngCore;
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    salt
}

/// Derives a key using HKDF-SHA256 with the provided salt.
///
/// # Arguments
/// * `master_key` - The master key material
/// * `salt` - Per-app random salt (use `generate_salt()` on first use, then persist)
/// * `info` - Context info (typically app name)
#[cfg(feature = "wallet")]
pub fn derive_key_with_salt(
    master_key: &[u8],
    salt: &[u8],
    info: &[u8],
) -> NineSResult<DerivedKey> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hk = Hkdf::<Sha256>::new(Some(salt), master_key);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .map_err(|_| NineSError::Other("hkdf expand failed".into()))?;
    Ok(DerivedKey(okm))
}

#[cfg(not(feature = "wallet"))]
pub fn derive_key_with_salt(
    _master_key: &[u8],
    _salt: &[u8],
    _info: &[u8],
) -> NineSResult<DerivedKey> {
    Err(NineSError::Other(
        "wallet feature disabled; key derivation unavailable".into(),
    ))
}

/// Legacy derive_key for backward compatibility.
/// Uses hard-coded salt - prefer `derive_key_with_salt` for new code.
#[cfg(feature = "wallet")]
pub fn derive_key(master_key: &[u8], info: &[u8]) -> NineSResult<DerivedKey> {
    // Legacy: hard-coded salt for backward compatibility
    derive_key_with_salt(master_key, b"nine-s", info)
}

#[cfg(not(feature = "wallet"))]
pub fn derive_key(_master_key: &[u8], _info: &[u8]) -> NineSResult<DerivedKey> {
    Err(NineSError::Other(
        "wallet feature disabled; key derivation unavailable".into(),
    ))
}

/// Encrypts plaintext with AES-256-GCM using path as authenticated additional data (AAD).
///
/// AAD binds ciphertext to the path, preventing path substitution attacks.
#[cfg(feature = "wallet")]
pub fn encrypt_with_aad(
    key: &DerivedKey,
    plaintext: &[u8],
    aad: &[u8],
) -> NineSResult<([u8; 12], Vec<u8>)> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use rand::RngCore;

    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|_| NineSError::Other("invalid aes key length".into()))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let ciphertext = cipher
        .encrypt(nonce, payload)
        .map_err(|_| NineSError::Other("encryption failed".into()))?;
    Ok((nonce_bytes, ciphertext))
}

#[cfg(not(feature = "wallet"))]
pub fn encrypt_with_aad(
    _key: &DerivedKey,
    _plaintext: &[u8],
    _aad: &[u8],
) -> NineSResult<([u8; 12], Vec<u8>)> {
    Err(NineSError::Other(
        "wallet feature disabled; encryption unavailable".into(),
    ))
}

/// Encrypts plaintext with AES-256-GCM using a provided nonce and AAD.
///
/// Use this when you need to pre-generate the nonce (e.g., for challenge computation).
#[cfg(feature = "wallet")]
pub fn encrypt_with_nonce(
    key: &DerivedKey,
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> NineSResult<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|_| NineSError::Other("invalid aes key length".into()))?;
    let nonce = Nonce::from_slice(nonce);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    cipher
        .encrypt(nonce, payload)
        .map_err(|_| NineSError::Other("encryption failed".into()))
}

#[cfg(not(feature = "wallet"))]
pub fn encrypt_with_nonce(
    _key: &DerivedKey,
    _nonce: &[u8; 12],
    _plaintext: &[u8],
    _aad: &[u8],
) -> NineSResult<Vec<u8>> {
    Err(NineSError::Other(
        "wallet feature disabled; encryption unavailable".into(),
    ))
}

/// Decrypts ciphertext with AES-256-GCM using path as AAD.
#[cfg(feature = "wallet")]
pub fn decrypt_with_aad(
    key: &DerivedKey,
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> NineSResult<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    let cipher = Aes256Gcm::new_from_slice(&key.0)
        .map_err(|_| NineSError::Other("invalid aes key length".into()))?;
    let nonce = Nonce::from_slice(nonce);
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    cipher
        .decrypt(nonce, payload)
        .map_err(|_| NineSError::Other("decryption failed (wrong key or tampered data)".into()))
}

#[cfg(not(feature = "wallet"))]
pub fn decrypt_with_aad(
    _key: &DerivedKey,
    _nonce: &[u8; 12],
    _ciphertext: &[u8],
    _aad: &[u8],
) -> NineSResult<Vec<u8>> {
    Err(NineSError::Other(
        "wallet feature disabled; decryption unavailable".into(),
    ))
}

/// Legacy encrypt without AAD - prefer `encrypt_with_aad` for new code.
#[cfg(feature = "wallet")]
pub fn encrypt(key: &DerivedKey, plaintext: &[u8]) -> NineSResult<([u8; 12], Vec<u8>)> {
    encrypt_with_aad(key, plaintext, &[])
}

#[cfg(not(feature = "wallet"))]
pub fn encrypt(_key: &DerivedKey, _plaintext: &[u8]) -> NineSResult<([u8; 12], Vec<u8>)> {
    Err(NineSError::Other(
        "wallet feature disabled; encryption unavailable".into(),
    ))
}

/// Legacy decrypt without AAD - prefer `decrypt_with_aad` for new code.
#[cfg(feature = "wallet")]
pub fn decrypt(key: &DerivedKey, nonce: &[u8; 12], ciphertext: &[u8]) -> NineSResult<Vec<u8>> {
    decrypt_with_aad(key, nonce, ciphertext, &[])
}

#[cfg(not(feature = "wallet"))]
pub fn decrypt(_key: &DerivedKey, _nonce: &[u8; 12], _ciphertext: &[u8]) -> NineSResult<Vec<u8>> {
    Err(NineSError::Other(
        "wallet feature disabled; decryption unavailable".into(),
    ))
}

/// Derives a key from a password using Argon2id.
///
/// # Arguments
/// * `password` - User password bytes
/// * `salt` - Unique salt (at least 16 bytes, use `generate_salt()`)
///
/// # Returns
/// DerivedKey suitable for use with HKDF for app-specific keys.
#[cfg(feature = "wallet")]
pub fn derive_key_from_password(password: &[u8], salt: &[u8]) -> NineSResult<DerivedKey> {
    use argon2::{Algorithm, Argon2, Params, Version};

    // Secure defaults: 64 MiB memory, 3 iterations, 4 parallelism
    let params = Params::new(65536, 3, 4, Some(32))
        .map_err(|e| NineSError::Other(format!("argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut output = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut output)
        .map_err(|e| NineSError::Other(format!("argon2 hash: {e}")))?;

    Ok(DerivedKey(output))
}

#[cfg(not(feature = "wallet"))]
pub fn derive_key_from_password(_password: &[u8], _salt: &[u8]) -> NineSResult<DerivedKey> {
    Err(NineSError::Other(
        "wallet feature disabled; password KDF unavailable".into(),
    ))
}

// Base64 encoding helpers for history encryption
#[cfg(feature = "wallet")]
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    BASE64.encode(bytes)
}

#[cfg(feature = "wallet")]
pub(crate) fn decode_base64(value: &str) -> NineSResult<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD as BASE64;
    use base64::Engine;
    BASE64
        .decode(value)
        .map_err(|_| NineSError::Other("invalid base64".into()))
}

// =============================================================================
// Base64url-no-pad helpers (PNIP-0011 compliant)
// =============================================================================

/// Encodes bytes as base64url without padding (PNIP-0011 DATA_FORMAT.md).
pub fn base64url_encode(bytes: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url without padding.
pub fn base64url_decode(value: &str) -> NineSResult<Vec<u8>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| NineSError::Other("invalid base64url".into()))
}

// =============================================================================
// KEK derivation for CEK wrapping (PNIP-0011 CRYPTO_SUITES.md §3)
// =============================================================================

/// Derives a Key Encryption Key (KEK) for CEK wrapping.
///
/// Per PNIP-0011:
/// - PRK = HKDF-Extract(envelope_salt, DerivedKey)
/// - KEK = HKDF-Expand(PRK, info="cek-wrap", L=32)
#[cfg(feature = "wallet")]
pub fn derive_kek(derived_key: &DerivedKey, envelope_salt: &[u8]) -> NineSResult<DerivedKey> {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hk = Hkdf::<Sha256>::new(Some(envelope_salt), &derived_key.0);
    let mut kek = [0u8; 32];
    hk.expand(b"cek-wrap", &mut kek)
        .map_err(|_| NineSError::Other("hkdf expand for kek failed".into()))?;
    Ok(DerivedKey(kek))
}

#[cfg(not(feature = "wallet"))]
pub fn derive_kek(_derived_key: &DerivedKey, _envelope_salt: &[u8]) -> NineSResult<DerivedKey> {
    Err(NineSError::Other(
        "wallet feature disabled; KEK derivation unavailable".into(),
    ))
}

// =============================================================================
// HMAC-SHA256 — Universal Auth Protocol primitive
// =============================================================================

/// Computes HMAC-SHA256 of a message with the given key.
///
/// This is a fundamental primitive for:
/// - Session token generation (HMAC-based tokens)
/// - Message authentication codes
/// - Key derivation (when combined with HKDF)
#[cfg(feature = "wallet")]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    type HmacSha256 = Hmac<Sha256>;

    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
    mac.update(message);
    let result = mac.finalize();
    result.into_bytes().into()
}

#[cfg(not(feature = "wallet"))]
pub fn hmac_sha256(_key: &[u8], _message: &[u8]) -> [u8; 32] {
    panic!("wallet feature disabled; HMAC unavailable")
}

// =============================================================================
// Constant-time comparison — prevents timing attacks
// =============================================================================

/// Compares two byte slices in constant time.
///
/// This prevents timing attacks when comparing secrets like:
/// - PIN hashes
/// - Session tokens
/// - MACs
///
/// Returns true if slices are equal, false otherwise.
/// The comparison time is independent of where (or if) the slices differ.
#[cfg(feature = "wallet")]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;

    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[cfg(not(feature = "wallet"))]
pub fn constant_time_eq(_a: &[u8], _b: &[u8]) -> bool {
    panic!("wallet feature disabled; constant-time comparison unavailable")
}

/// Generates random bytes using a cryptographically secure RNG.
///
/// This is the proper primitive for:
/// - Salt generation
/// - Nonce generation
/// - Session token entropy
#[cfg(feature = "wallet")]
pub fn random_bytes(len: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut bytes = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_salt_is_random() {
        let salt1 = generate_salt();
        let salt2 = generate_salt();
        assert_ne!(salt1, salt2);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn hkdf_with_salt_derives_consistent_key() {
        let master = b"master key";
        let salt = generate_salt();
        let key1 = derive_key_with_salt(master, &salt, b"app").unwrap();
        let key2 = derive_key_with_salt(master, &salt, b"app").unwrap();
        assert_eq!(key1.0, key2.0);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn hkdf_different_salts_different_keys() {
        let master = b"master key";
        let salt1 = generate_salt();
        let salt2 = generate_salt();
        let key1 = derive_key_with_salt(master, &salt1, b"app").unwrap();
        let key2 = derive_key_with_salt(master, &salt2, b"app").unwrap();
        assert_ne!(key1.0, key2.0);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn encrypt_decrypt_with_aad_roundtrip() {
        let key = derive_key(b"master", b"app").unwrap();
        let plaintext = b"secret data";
        let aad = b"/vault/profile";
        let (nonce, ciphertext) = encrypt_with_aad(&key, plaintext, aad).unwrap();
        let decrypted = decrypt_with_aad(&key, &nonce, &ciphertext, aad).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn aad_mismatch_fails_decryption() {
        let key = derive_key(b"master", b"app").unwrap();
        let plaintext = b"secret data";
        let (nonce, ciphertext) = encrypt_with_aad(&key, plaintext, b"/vault/profile").unwrap();
        // Wrong AAD should fail
        let result = decrypt_with_aad(&key, &nonce, &ciphertext, b"/vault/other");
        assert!(result.is_err());
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn argon2_derives_consistent_key() {
        let password = b"correct horse battery staple";
        let salt = generate_argon2_salt();
        let key1 = derive_key_from_password(password, &salt).unwrap();
        let key2 = derive_key_from_password(password, &salt).unwrap();
        assert_eq!(key1.0, key2.0);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn argon2_different_salts_different_keys() {
        let password = b"password";
        let salt1 = generate_argon2_salt();
        let salt2 = generate_argon2_salt();
        let key1 = derive_key_from_password(password, &salt1).unwrap();
        let key2 = derive_key_from_password(password, &salt2).unwrap();
        assert_ne!(key1.0, key2.0);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn argon2_different_passwords_different_keys() {
        let salt = generate_argon2_salt();
        let key1 = derive_key_from_password(b"password1", &salt).unwrap();
        let key2 = derive_key_from_password(b"password2", &salt).unwrap();
        assert_ne!(key1.0, key2.0);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn hmac_sha256_produces_consistent_output() {
        let key = b"secret key";
        let message = b"hello world";
        let mac1 = hmac_sha256(key, message);
        let mac2 = hmac_sha256(key, message);
        assert_eq!(mac1, mac2);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn hmac_sha256_different_keys_different_output() {
        let message = b"hello world";
        let mac1 = hmac_sha256(b"key1", message);
        let mac2 = hmac_sha256(b"key2", message);
        assert_ne!(mac1, mac2);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn hmac_sha256_different_messages_different_output() {
        let key = b"secret key";
        let mac1 = hmac_sha256(key, b"message1");
        let mac2 = hmac_sha256(key, b"message2");
        assert_ne!(mac1, mac2);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn constant_time_eq_equal_slices() {
        let a = b"hello world";
        let b = b"hello world";
        assert!(constant_time_eq(a, b));
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn constant_time_eq_different_slices() {
        let a = b"hello world";
        let b = b"hello worle";
        assert!(!constant_time_eq(a, b));
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn constant_time_eq_different_lengths() {
        let a = b"hello";
        let b = b"hello world";
        assert!(!constant_time_eq(a, b));
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn random_bytes_produces_correct_length() {
        let bytes = random_bytes(32);
        assert_eq!(bytes.len(), 32);
        let bytes = random_bytes(16);
        assert_eq!(bytes.len(), 16);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn random_bytes_produces_different_output() {
        let bytes1 = random_bytes(32);
        let bytes2 = random_bytes(32);
        assert_ne!(bytes1, bytes2);
    }
}
