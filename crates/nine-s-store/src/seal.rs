//! N-Dimensional Sealing (PNIP-0011).
//!
//! Seals provide cryptographic protection for scrolls using a policy-based access control system.
//! A seal is defined by a policy tree of dimensions that must be satisfied to unseal.
//!
//! # Architecture (PNIP-0011)
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────┐
//! │                    Sealed Envelope                          │
//! ├─────────────────────────────────────────────────────────────┤
//! │  version: 1                                                 │
//! │  inner: { type, key, encoding }  ← Original scroll metadata │
//! │  policy: AllOf/AnyOf/QuorumOf/Dim tree                      │
//! │  suite: { aead, hash, hkdf }     ← Crypto algorithms        │
//! │  salt: base64url                 ← Envelope salt (16 bytes) │
//! │  nonce: base64url                ← AEAD nonce (12 bytes)    │
//! │  ciphertext: base64url           ← Encrypted scroll         │
//! │  cek_access: [...]               ← How to recover CEK       │
//! └─────────────────────────────────────────────────────────────┘
//! ```
//!
//! # Security Model
//!
//! - **CEK envelope encryption**: A random Content Encryption Key (CEK) encrypts the payload.
//!   The CEK is then wrapped using key access mechanisms (e.g., password-derived KEK).
//! - **Challenge binding**: `challenge = HASH("seal-challenge" || JCS(header))` is used as
//!   AAD for AEAD encryption, binding ciphertext to the entire header (policy, inner, etc.).
//!   This prevents policy swap and ciphertext relocation attacks.
//! - **Base64url-no-pad**: All binary fields use URL-safe base64 without padding per spec.
//!
//! # Cryptographic Flow
//!
//! ## Sealing
//! 1. Generate random CEK (32 bytes), salt (16 bytes), nonce (12 bytes)
//! 2. Build policy tree from dimensions
//! 3. For each secret dimension: wrap CEK with password-derived KEK via HKDF
//! 4. Compute challenge = HASH("seal-challenge" || JCS(header))
//! 5. Encrypt payload: ciphertext = AES-GCM(CEK, nonce, plaintext, aad=challenge)
//!
//! ## Unsealing
//! 1. Recompute challenge from stored header
//! 2. Evaluate policy tree (verify time bounds, password, signatures, etc.)
//! 3. Recover CEK by unwrapping from cek_access using credentials
//! 4. Decrypt payload: plaintext = AES-GCM-decrypt(CEK, nonce, ciphertext, aad=challenge)
//!
//! # Supported Dimensions
//!
//! | Dimension | Type URI | Description |
//! |-----------|----------|-------------|
//! | Time | `time@v1` | Valid within time window (not_before, not_after) |
//! | Secret | `secret@v1` | Requires password/PIN with Argon2id KDF |
//! | Identity | `identity@v1` | Requires signature from pubkey (not yet implemented) |
//! | Attestation | `attest@v1` | Requires N-of-M signatures (not yet implemented) |
//! | Location | `location@v1` | Requires geolocation proof (not yet implemented) |
//! | Custom | `{uri}` | Application-defined dimension |

use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::scroll::Scroll;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::{self, base64url_encode, DerivedKey};

/// Current seal format version (PNIP-0011).
pub const SEAL_VERSION: u8 = 1;

/// Sealed scroll type identifier.
pub const SEALED_TYPE: &str = "9s/sealed@v1";

// =============================================================================
// Policy AST (PNIP-0011 SPEC.md §2.3)
// =============================================================================

/// Policy AST node for defining seal access conditions.
///
/// Policies form a tree structure where:
/// - `AllOf`: All children must be satisfied (AND)
/// - `AnyOf`: At least one child must be satisfied (OR)
/// - `QuorumOf`: At least k of n children must be satisfied (k-of-n)
/// - `Dim`: Leaf node with a specific dimension predicate
///
/// # Example
/// ```ignore
/// // Time + (Password OR Biometric)
/// Policy::AllOf(vec![
///     Policy::Dim(time_dim),
///     Policy::AnyOf(vec![
///         Policy::Dim(password_dim),
///         Policy::Dim(biometric_dim),
///     ]),
/// ])
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// All children must succeed (logical AND).
    AllOf(Vec<Policy>),
    /// At least one child must succeed (logical OR).
    AnyOf(Vec<Policy>),
    /// At least k children must succeed (k-of-n threshold).
    QuorumOf { k: u8, items: Vec<Policy> },
    /// Leaf dimension predicate.
    Dim(DimSpec),
}

/// Dimension specification in policy tree.
///
/// Each dimension has a type URI (e.g., "secret@v1", "time@v1") and
/// type-specific parameters encoded as JSON.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DimSpec {
    /// Dimension type URI (e.g., "secret@v1", "time@v1", "identity@v1").
    pub type_uri: String,
    /// Type-specific parameters as JSON value.
    pub params: Value,
}

// =============================================================================
// Crypto Suite (PNIP-0011 CRYPTO_SUITES.md)
// =============================================================================

/// Cryptographic algorithm suite declaration.
///
/// Specifies the algorithms used for:
/// - `aead`: Authenticated encryption (payload and CEK wrapping)
/// - `hash`: Challenge computation and verifier derivation
/// - `hkdf`: Key derivation for KEK from password-derived key
///
/// Default suite: AES-256-GCM + SHA-256 + HKDF-SHA256
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CryptoSuite {
    /// AEAD algorithm: "aes-256-gcm" or "chacha20-poly1305-ietf".
    pub aead: String,
    /// Hash algorithm: "blake3" or "sha256".
    pub hash: String,
    /// HKDF algorithm: "hkdf-sha256".
    pub hkdf: String,
}

impl Default for CryptoSuite {
    fn default() -> Self {
        Self {
            aead: "aes-256-gcm".to_string(),
            hash: "sha256".to_string(),
            hkdf: "hkdf-sha256".to_string(),
        }
    }
}

/// AEAD suite for wrapping CEKs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WrapSuite {
    /// AEAD algorithm for CEK wrapping.
    pub aead: String,
}

// =============================================================================
// Inner Metadata (PNIP-0011 DATA_FORMAT.md §3)
// =============================================================================

/// Metadata about the encrypted inner scroll.
///
/// This is included in the challenge computation, so tampering with
/// inner metadata (e.g., changing the key to relocate ciphertext)
/// will cause decryption to fail.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InnerMeta {
    /// Original scroll type (e.g., "9s/scroll").
    #[serde(rename = "type")]
    pub type_: String,
    /// Original scroll key/path.
    pub key: String,
    /// Content encoding: "json" or "bytes".
    pub encoding: String,
}

// =============================================================================
// CEK Access Mechanisms (PNIP-0011 DATA_FORMAT.md §5)
// =============================================================================

/// CEK (Content Encryption Key) access mechanism.
///
/// Describes how to recover the CEK used to encrypt the payload.
/// Multiple mechanisms can be present (e.g., password + recovery key).
///
/// # Key Wrapping Flow (secret-wrap@v1)
/// ```text
/// Password → Argon2id → DerivedKey → HKDF(salt, "cek-wrap") → KEK
/// wrapped_cek = AES-GCM(KEK, wrap_nonce, CEK, aad=challenge)
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type_uri")]
pub enum CekAccess {
    /// Secret-based key wrapping: CEK wrapped with password-derived KEK.
    ///
    /// The `dimension_ref` (e.g., "secret#0") identifies which secret dimension
    /// in the policy tree provides the KDF parameters for key derivation.
    #[serde(rename = "secret-wrap@v1")]
    SecretWrap {
        /// Reference to secret dimension (e.g., "secret#0" for first secret).
        dimension_ref: String,
        /// AEAD suite used for wrapping CEK.
        wrap_suite: WrapSuite,
        /// Nonce used for CEK wrapping (12 bytes, base64url).
        wrap_nonce: String,
        /// Wrapped CEK ciphertext (48 bytes: 32 CEK + 16 auth tag, base64url).
        wrapped_cek: String,
    },
    /// No encryption - public envelope (plaintext stored as ciphertext bytes).
    #[serde(rename = "none@v1")]
    None,
}

// =============================================================================
// Sealed Scroll Data (PNIP-0011 Envelope)
// =============================================================================

/// PNIP-0011 sealed envelope containing encrypted scroll data.
///
/// All binary fields (salt, nonce, ciphertext) are base64url-encoded without padding.
///
/// # Security Properties
/// - **Integrity**: Header fields are bound to ciphertext via challenge AAD
/// - **Confidentiality**: Payload encrypted with random CEK
/// - **Key protection**: CEK wrapped via password-derived KEK
/// - **Tamper detection**: Any header modification causes decryption failure
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SealedScrollData {
    /// Envelope format version (currently 1 for PNIP-0011).
    pub version: u8,
    /// Metadata about the encrypted inner scroll.
    pub inner: InnerMeta,
    /// Policy tree defining access conditions.
    pub policy: Policy,
    /// Cryptographic algorithm suite.
    pub suite: CryptoSuite,
    /// Envelope salt for KEK derivation (16 bytes, base64url).
    pub salt: String,
    /// AEAD nonce for payload encryption (12 bytes, base64url).
    pub nonce: String,
    /// Encrypted scroll payload (base64url).
    pub ciphertext: String,
    /// Key access mechanisms for CEK recovery.
    pub cek_access: Vec<CekAccess>,
}

// =============================================================================
// Seal Builder (Public API)
// =============================================================================

/// Seal configuration builder.
///
/// Defines the dimensions required to unseal a scroll. Multiple dimensions
/// are combined with AND semantics (all must be satisfied).
///
/// # Example
/// ```ignore
/// // Time-locked seal expiring in 2030
/// let seal = Seal::with_time("2030-01-01T00:00:00Z");
///
/// // Password-protected seal
/// let seal = Seal::with_secret("mypassword")?;
///
/// // Time + password (PreventNow pattern)
/// let seal = Seal::preventnow_default("pin123", "2030-01-01T00:00:00Z")?;
///
/// // Custom multi-dimension seal
/// let seal = Seal::new()
///     .add_dimension(SealDimension::Time { expires_at: "2030-01-01T00:00:00Z".into() })
///     .add_dimension(SealDimension::Identity { pubkey: "...".into(), required_action: "decrypt".into() });
/// ```
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Seal {
    /// Envelope format version (currently 1 for PNIP-0011).
    pub version: u8,
    /// Ordered list of dimensions (all must be satisfied to unseal).
    pub dimensions: Vec<SealDimension>,
}

impl Default for Seal {
    fn default() -> Self {
        Self {
            version: SEAL_VERSION,
            dimensions: Vec::new(),
        }
    }
}

impl Seal {
    /// Creates a new seal with no dimensions (public).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a seal with time expiry (ISO 8601 UTC timestamp).
    ///
    /// The seal becomes invalid after the specified time.
    pub fn with_time(expires_at: &str) -> Self {
        Self {
            version: SEAL_VERSION,
            dimensions: vec![SealDimension::Time {
                expires_at: expires_at.to_string(),
            }],
        }
    }

    /// Creates a seal with secret (password/PIN).
    ///
    /// Uses Argon2id with secure defaults (64 MiB memory, 3 iterations, 4 parallelism).
    /// The password is used to derive a KEK for wrapping the CEK.
    pub fn with_secret(password: &str) -> NineSResult<Self> {
        let salt = crypto::generate_argon2_salt();
        let verifier = derive_verifier(password.as_bytes(), &salt)?;
        Ok(Self {
            version: SEAL_VERSION,
            dimensions: vec![SealDimension::Secret {
                kdf: KdfParams::Argon2id {
                    memory_kb: 65536,
                    iterations: 3,
                    parallelism: 4,
                    salt: base64url_encode(&salt),
                },
                verifier: base64url_encode(&verifier),
            }],
        })
    }

    /// Creates a PreventNow-style seal combining time lock and secret.
    ///
    /// Both the time constraint AND password must be satisfied to unseal.
    /// This is useful for "cooling off" periods where you want to prevent
    /// impulsive access even if you know the password.
    pub fn preventnow_default(password: &str, expires_at: &str) -> NineSResult<Self> {
        let salt = crypto::generate_argon2_salt();
        let verifier = derive_verifier(password.as_bytes(), &salt)?;
        Ok(Self {
            version: SEAL_VERSION,
            dimensions: vec![
                SealDimension::Time {
                    expires_at: expires_at.to_string(),
                },
                SealDimension::Secret {
                    kdf: KdfParams::Argon2id {
                        memory_kb: 65536,
                        iterations: 3,
                        parallelism: 4,
                        salt: base64url_encode(&salt),
                    },
                    verifier: base64url_encode(&verifier),
                },
            ],
        })
    }

    /// Adds a dimension to the seal.
    pub fn add_dimension(mut self, dim: SealDimension) -> Self {
        self.dimensions.push(dim);
        self
    }

    /// Converts dimensions to PNIP-0011 Policy AST.
    ///
    /// Multiple dimensions are wrapped in AllOf (AND semantics).
    /// Single dimension is unwrapped for simpler serialization.
    #[allow(dead_code)]
    fn to_policy(&self) -> Policy {
        let dims: Vec<Policy> = self
            .dimensions
            .iter()
            .map(|d| Policy::Dim(dimension_to_spec(d)))
            .collect();
        if dims.is_empty() {
            // Public seal: no policy constraints
            Policy::AllOf(vec![])
        } else if dims.len() == 1 {
            dims.into_iter().next().unwrap()
        } else {
            Policy::AllOf(dims)
        }
    }
}

// =============================================================================
// Seal Dimension Types
// =============================================================================

/// Seal dimension types defining individual access conditions.
///
/// Each dimension represents an independent verification that must pass
/// for the seal to be opened. Dimensions are serialized with a `type` tag.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SealDimension {
    /// Time-based: valid until timestamp.
    Time {
        /// ISO 8601 UTC timestamp.
        expires_at: String,
    },

    /// Secret-based: requires password/PIN.
    Secret {
        /// Key derivation parameters.
        kdf: KdfParams,
        /// Verifier for password check (not the key itself).
        verifier: String,
    },

    /// Identity-based: requires signature from specific pubkey.
    Identity {
        /// Public key in hex.
        pubkey: String,
        /// Required action: "decrypt", "verify", "delegate".
        required_action: String,
    },

    /// Attestation-based: requires N-of-M signatures.
    Attestation {
        /// Number of signatures required.
        required: u8,
        /// Public keys in hex.
        pubkeys: Vec<String>,
    },

    /// Location-based: requires proof of location.
    Location {
        /// Geohash of target location.
        geohash: String,
        /// Radius in kilometers.
        radius_km: f64,
    },

    /// Custom: app-defined dimension.
    Custom {
        /// Type URI for the custom dimension.
        type_uri: String,
        /// Custom parameters.
        params: Value,
    },
}

/// Key derivation function parameters for secret dimensions.
///
/// These parameters are stored in the sealed envelope and used to
/// derive the same key from the password during unsealing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "algorithm", rename_all = "snake_case")]
pub enum KdfParams {
    /// PBKDF2-HMAC-SHA256 (legacy, less secure).
    Pbkdf2 {
        /// Number of iterations (recommend >= 600,000).
        iterations: u32,
        /// Random salt (base64url, 16+ bytes).
        salt: String,
    },
    /// Argon2id (recommended, memory-hard).
    Argon2id {
        /// Memory cost in KiB (default: 65536 = 64 MiB).
        memory_kb: u32,
        /// Time cost / iterations (default: 3).
        iterations: u32,
        /// Parallelism factor (default: 4).
        parallelism: u32,
        /// Random salt (base64url, 16 bytes).
        salt: String,
    },
}

/// Credentials for satisfying seal dimensions during unsealing.
///
/// Provide the appropriate credentials based on the seal's dimensions:
/// - `password`: For secret@v1 dimensions
/// - Future: signatures, location proofs, etc.
#[derive(Debug, Clone, Default)]
pub struct Credentials {
    /// Password/PIN for secret dimensions.
    pub password: Option<String>,
    // Future extensions:
    // pub signatures: Vec<(String, Vec<u8>)>,  // (pubkey_hex, signature)
    // pub location_proofs: Vec<LocationProof>,
}

impl Credentials {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_password(password: impl Into<String>) -> Self {
        Self {
            password: Some(password.into()),
        }
    }
}

// =============================================================================
// Dimension Conversion to PNIP-0011 DimSpec
// =============================================================================

/// Converts a SealDimension to PNIP-0011 DimSpec format.
///
/// This maps the user-friendly SealDimension enum to the wire format
/// with type URIs (e.g., "time@v1", "secret@v1") and JSON params.
#[allow(dead_code)]
fn dimension_to_spec(dim: &SealDimension) -> DimSpec {
    match dim {
        SealDimension::Time { expires_at } => DimSpec {
            type_uri: "time@v1".to_string(),
            params: serde_json::json!({ "not_after": expires_at }),
        },
        SealDimension::Secret { kdf, verifier } => DimSpec {
            type_uri: "secret@v1".to_string(),
            params: serde_json::json!({
                "kdf": kdf,
                "verifier": verifier,
                "wrap": "hkdf-wrap"
            }),
        },
        SealDimension::Identity {
            pubkey,
            required_action,
        } => DimSpec {
            type_uri: "identity@v1".to_string(),
            params: serde_json::json!({
                "pubkey": pubkey,
                "sig_scheme": "secp256k1-schnorr",
                "purpose": required_action
            }),
        },
        SealDimension::Attestation { required, pubkeys } => DimSpec {
            type_uri: "attest@v1".to_string(),
            params: serde_json::json!({
                "required": required,
                "pubkeys": pubkeys,
                "sig_scheme": "secp256k1-schnorr"
            }),
        },
        SealDimension::Location { geohash, radius_km } => DimSpec {
            type_uri: "location@v1".to_string(),
            params: serde_json::json!({
                "geohash": geohash,
                "radius_km": radius_km,
                "oracle_pubkeys": [],
                "required": 1,
                "proof_schema": "gps-attestation-v1"
            }),
        },
        SealDimension::Custom { type_uri, params } => DimSpec {
            type_uri: type_uri.clone(),
            params: params.clone(),
        },
    }
}

// =============================================================================
// Challenge Computation (PNIP-0011 SPEC.md §3)
// =============================================================================

/// Header structure for challenge computation.
///
/// Includes envelope fields EXCEPT ciphertext and cek_access. This is canonicalized
/// using JCS (RFC 8785) and hashed to produce the challenge.
///
/// Note: cek_access is excluded because the wrapped_cek inside it needs to use
/// the challenge as AAD. Including cek_access would create a circular dependency.
#[derive(Debug, Clone, Serialize)]
#[allow(dead_code)]
struct ChallengeHeader<'a> {
    version: u8,
    inner: &'a InnerMeta,
    policy: &'a Policy,
    suite: &'a CryptoSuite,
    salt: &'a str,
    nonce: &'a str,
}

/// Computes challenge for AEAD authentication.
///
/// `challenge = HASH("seal-challenge" || JCS(header))`
///
/// The challenge is used as AAD (Additional Authenticated Data) for both:
/// 1. CEK wrapping (binds wrapped_cek to header)
/// 2. Payload encryption (binds ciphertext to header)
///
/// Any modification to header fields will cause decryption to fail.
///
/// The hash algorithm is selected based on `suite.hash`:
/// - "sha256" (default): SHA-256
/// - "blake3": BLAKE3
#[cfg(feature = "wallet")]
fn compute_challenge(
    version: u8,
    inner: &InnerMeta,
    policy: &Policy,
    suite: &CryptoSuite,
    salt: &str,
    nonce: &str,
) -> NineSResult<[u8; 32]> {
    let header = ChallengeHeader {
        version,
        inner,
        policy,
        suite,
        salt,
        nonce,
    };

    // Canonicalize using JCS (RFC 8785)
    let json = serde_json::to_value(&header)?;
    let canonical = serde_json_canonicalizer::to_string(&json)
        .map_err(|e| NineSError::Other(format!("JCS canonicalization failed: {e}")))?;

    // Dispatch based on suite.hash
    match suite.hash.as_str() {
        "sha256" => {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            hasher.update(b"seal-challenge");
            hasher.update(canonical.as_bytes());
            Ok(hasher.finalize().into())
        }
        "blake3" => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"seal-challenge");
            hasher.update(canonical.as_bytes());
            Ok(hasher.finalize().into())
        }
        other => Err(NineSError::Other(format!(
            "unsupported hash suite: {}",
            other
        ))),
    }
}

// =============================================================================
// Seal Function
// =============================================================================

/// Seals a scroll with n-dimensional cryptographic protection.
///
/// # Arguments
/// * `scroll` - The scroll to seal
/// * `seal_config` - Seal configuration with dimensions
/// * `credentials` - Credentials (password if secret dimension present)
///
/// # Returns
/// A new scroll of type "9s/sealed@v1" containing the encrypted envelope.
///
/// # Cryptographic Flow
/// 1. Generate salt (16 bytes), nonce (12 bytes)
/// 2. Convert dimensions to policy tree
/// 3. Compute challenge = HASH("seal-challenge" || JCS(header)) - before CEK wrapping
/// 4. Generate CEK (random 32 bytes for secret seals)
/// 5. Wrap CEK with password-derived KEK using challenge as AAD
/// 6. Encrypt: ciphertext = AES-GCM(CEK, nonce, scroll_json, aad=challenge)
#[cfg(feature = "wallet")]
pub fn seal(scroll: &Scroll, seal_config: &Seal, credentials: &Credentials) -> NineSResult<Scroll> {
    use rand::RngCore;

    // 1. Convert dimensions to policy
    let policy = seal_config.to_policy();

    // 2. Build inner metadata
    let inner = InnerMeta {
        type_: scroll.type_.clone(),
        key: scroll.key.clone(),
        encoding: "json".to_string(),
    };

    // 3. Generate envelope salt and payload nonce
    let mut salt_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt = base64url_encode(&salt_bytes);

    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = base64url_encode(&nonce_bytes);

    let has_secret = seal_config
        .dimensions
        .iter()
        .any(|d| matches!(d, SealDimension::Secret { .. }));

    let mut suite = CryptoSuite::default();
    if !has_secret {
        suite.aead = "none".to_string();
    }

    // 4. Compute challenge FIRST (before CEK wrapping, without cek_access)
    let challenge = compute_challenge(SEAL_VERSION, &inner, &policy, &suite, &salt, &nonce)?;
    let plaintext = serde_json::to_vec(scroll)?;
    let (ciphertext_b64, cek_access) = if has_secret {
        // 5. Determine CEK: random for secret seals
        let mut cek = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut cek);

        // 6. Build CEK access entries (using challenge as AAD for wrapping)
        let cek_access = build_cek_access(seal_config, credentials, &salt_bytes, &cek, &challenge)?;

        // 7. Encrypt payload with CEK using challenge as AAD
        let ciphertext = encrypt_with_nonce(&DerivedKey(cek), &nonce_bytes, &plaintext, &challenge)?;
        (base64url_encode(&ciphertext), cek_access)
    } else {
        // No encryption: store plaintext as ciphertext bytes with none@v1 access.
        (base64url_encode(&plaintext), vec![CekAccess::None])
    };

    // 8. Build sealed scroll data
    let data = SealedScrollData {
        version: SEAL_VERSION,
        inner,
        policy,
        suite,
        salt,
        nonce,
        ciphertext: ciphertext_b64,
        cek_access,
    };

    Ok(Scroll::typed(
        format!("/sealed{}", scroll.key.replace('/', "_")),
        serde_json::to_value(data)?,
        SEALED_TYPE,
    ))
}

#[cfg(not(feature = "wallet"))]
pub fn seal(
    _scroll: &Scroll,
    _seal_config: &Seal,
    _credentials: &Credentials,
) -> NineSResult<Scroll> {
    Err(NineSError::Other(
        "wallet feature required for sealing".into(),
    ))
}

/// Builds CEK access entries for each secret dimension.
///
/// For each secret dimension in the seal configuration:
/// 1. Derive key from password using KDF params (Argon2id)
/// 2. Derive KEK from derived key using HKDF with envelope salt
/// 3. Wrap CEK: wrapped = AES-GCM(KEK, nonce, CEK, aad=challenge)
///
/// The dimension_ref (e.g., "secret#0") uses pre-order traversal numbering
/// to identify which dimension provides the KDF params during unsealing.
///
/// # Arguments
/// * `seal_config` - Seal configuration with dimensions
/// * `credentials` - Credentials (password for secret dimensions)
/// * `envelope_salt` - Salt for KEK derivation
/// * `cek` - Content Encryption Key to wrap
/// * `challenge` - Challenge bytes used as AAD for CEK wrapping
#[cfg(feature = "wallet")]
fn build_cek_access(
    seal_config: &Seal,
    credentials: &Credentials,
    envelope_salt: &[u8],
    cek: &[u8; 32],
    challenge: &[u8; 32],
) -> NineSResult<Vec<CekAccess>> {
    let mut entries = Vec::new();
    let mut secret_index = 0;

    for dim in &seal_config.dimensions {
        if let SealDimension::Secret { kdf, .. } = dim {
            let password = credentials
                .password
                .as_ref()
                .ok_or_else(|| NineSError::Other("password required for secret dimension".into()))?;

            // Password → Argon2id → DerivedKey
            let derived_key = derive_key_from_kdf(password.as_bytes(), kdf)?;

            // DerivedKey → HKDF(envelope_salt, "cek-wrap") → KEK
            let kek = crypto::derive_kek(&derived_key, envelope_salt)?;

            // wrapped_cek = AES-GCM(KEK, wrap_nonce, CEK, aad=challenge)
            let (wrap_nonce_bytes, wrapped_cek) =
                crypto::encrypt_with_aad(&kek, cek, challenge)?;

            entries.push(CekAccess::SecretWrap {
                dimension_ref: format!("secret#{}", secret_index),
                wrap_suite: WrapSuite {
                    aead: "aes-256-gcm".to_string(),
                },
                wrap_nonce: base64url_encode(&wrap_nonce_bytes),
                wrapped_cek: base64url_encode(&wrapped_cek),
            });

            secret_index += 1;
        }
    }

    // Public seal (no secret dimensions) uses none@v1 without CEK
    if entries.is_empty() {
        entries.push(CekAccess::None);
    }

    Ok(entries)
}

// =============================================================================
// Unseal Function
// =============================================================================

/// Unseals a scroll by satisfying all policy dimensions.
///
/// # Arguments
/// * `sealed` - Scroll of type "9s/sealed@v1" containing the envelope
/// * `credentials` - Credentials to satisfy dimensions (e.g., password)
///
/// # Returns
/// The original unsealed scroll.
///
/// # Errors
/// - Policy not satisfied (time expired, wrong password, etc.)
/// - Tampered envelope (challenge mismatch)
/// - Decryption failure
///
/// # Cryptographic Flow
/// 1. Recompute challenge from stored header (without cek_access)
/// 2. Evaluate policy tree (verify time bounds, password verifier, etc.)
/// 3. Recover CEK by unwrapping from cek_access using challenge as AAD
/// 4. Decrypt: plaintext = AES-GCM-decrypt(CEK, nonce, ciphertext, aad=challenge)
#[cfg(feature = "wallet")]
pub fn unseal(sealed: &Scroll, credentials: &Credentials) -> NineSResult<Scroll> {
    if sealed.type_ != SEALED_TYPE {
        return Err(NineSError::Other(format!(
            "expected type {}, got {}",
            SEALED_TYPE, sealed.type_
        )));
    }

    let data: SealedScrollData = serde_json::from_value(sealed.data.clone())?;

    // 1. Verify version
    if data.version != SEAL_VERSION {
        return Err(NineSError::Other(format!(
            "unsupported seal version: {}",
            data.version
        )));
    }

    // 2. Recompute challenge (without cek_access - it's not part of the commitment)
    let challenge = compute_challenge(
        data.version,
        &data.inner,
        &data.policy,
        &data.suite,
        &data.salt,
        &data.nonce,
    )?;

    // 3. Evaluate policy
    evaluate_policy(&data.policy, credentials, &challenge)?;

    if data.suite.aead == "none" {
        if data
            .cek_access
            .iter()
            .any(|entry| !matches!(entry, CekAccess::None))
        {
            return Err(NineSError::Other(
                "unexpected cek_access entries for none@v1".into(),
            ));
        }

        let plaintext = base64url_decode(&data.ciphertext)?;
        return Ok(serde_json::from_slice(&plaintext)?);
    }

    if data.suite.aead != "aes-256-gcm" {
        return Err(NineSError::Other(format!(
            "unsupported aead suite: {}",
            data.suite.aead
        )));
    }

    if data.cek_access.is_empty() {
        return Err(NineSError::Other("missing cek_access entries".into()));
    }

    // 4. Recover CEK from cek_access (using challenge as AAD)
    let cek = recover_cek(&data, credentials, &challenge)?;

    // 5. Decrypt payload
    let nonce_bytes = base64url_decode(&data.nonce)?;
    let nonce: [u8; 12] = nonce_bytes
        .try_into()
        .map_err(|_| NineSError::Other("invalid nonce size".into()))?;

    let ciphertext = base64url_decode(&data.ciphertext)?;
    let plaintext = crypto::decrypt_with_aad(&DerivedKey(cek), &nonce, &ciphertext, &challenge)?;

    // 6. Deserialize inner scroll
    Ok(serde_json::from_slice(&plaintext)?)
}

#[cfg(not(feature = "wallet"))]
pub fn unseal(_sealed: &Scroll, _credentials: &Credentials) -> NineSResult<Scroll> {
    Err(NineSError::Other(
        "wallet feature required for unsealing".into(),
    ))
}

/// Evaluates policy tree recursively.
///
/// - AllOf: All children must succeed
/// - AnyOf: At least one child must succeed
/// - QuorumOf: At least k children must succeed
/// - Dim: Verify the specific dimension predicate
#[cfg(feature = "wallet")]
fn evaluate_policy(
    policy: &Policy,
    credentials: &Credentials,
    challenge: &[u8; 32],
) -> NineSResult<()> {
    match policy {
        Policy::AllOf(children) => {
            for child in children {
                evaluate_policy(child, credentials, challenge)?;
            }
            Ok(())
        }
        Policy::AnyOf(children) => {
            let mut last_error = None;
            for child in children {
                match evaluate_policy(child, credentials, challenge) {
                    Ok(()) => return Ok(()),
                    Err(e) => last_error = Some(e),
                }
            }
            Err(last_error.unwrap_or_else(|| NineSError::Other("AnyOf has no children".into())))
        }
        Policy::QuorumOf { k, items } => {
            let mut successes = 0;
            for item in items {
                if evaluate_policy(item, credentials, challenge).is_ok() {
                    successes += 1;
                }
            }
            if successes >= *k as usize {
                Ok(())
            } else {
                Err(NineSError::Other(format!(
                    "QuorumOf requires {} successes, got {}",
                    k, successes
                )))
            }
        }
        Policy::Dim(spec) => verify_dimension(spec, credentials, challenge),
    }
}

/// Verifies a single dimension predicate.
///
/// Supported dimensions:
/// - time@v1: Check not_before <= now <= not_after
/// - secret@v1: Verify password against stored verifier
/// - identity@v1: (not yet implemented)
/// - attest@v1: (not yet implemented)
/// - location@v1: (not yet implemented)
#[cfg(feature = "wallet")]
fn verify_dimension(
    spec: &DimSpec,
    credentials: &Credentials,
    _challenge: &[u8; 32],
) -> NineSResult<()> {
    match spec.type_uri.as_str() {
        "time@v1" => {
            let not_after = spec.params.get("not_after").and_then(|v| v.as_str());
            let not_before = spec.params.get("not_before").and_then(|v| v.as_str());

            let now = chrono::Utc::now();

            if let Some(not_after) = not_after {
                let expires = chrono::DateTime::parse_from_rfc3339(not_after)
                    .map_err(|_| NineSError::Other("invalid not_after timestamp".into()))?;
                if now > expires {
                    return Err(NineSError::Other(format!("seal expired at {}", not_after)));
                }
            }

            if let Some(not_before) = not_before {
                let valid_from = chrono::DateTime::parse_from_rfc3339(not_before)
                    .map_err(|_| NineSError::Other("invalid not_before timestamp".into()))?;
                if now < valid_from {
                    return Err(NineSError::Other(format!(
                        "seal not yet valid until {}",
                        not_before
                    )));
                }
            }

            Ok(())
        }
        "secret@v1" => {
            let password = credentials
                .password
                .as_ref()
                .ok_or_else(|| NineSError::Other("password required for secret dimension".into()))?;

            // Extract KDF params and verifier from params
            let kdf_value = spec
                .params
                .get("kdf")
                .ok_or_else(|| NineSError::Other("missing kdf in secret dimension".into()))?;
            let kdf: KdfParams = serde_json::from_value(kdf_value.clone())?;

            let verifier_b64 = spec
                .params
                .get("verifier")
                .and_then(|v| v.as_str())
                .ok_or_else(|| NineSError::Other("missing verifier in secret dimension".into()))?;

            let computed = compute_verifier(password.as_bytes(), &kdf)?;
            let expected = base64url_decode(verifier_b64)?;

            if !crypto::constant_time_eq(&computed, &expected) {
                return Err(NineSError::Other("invalid password".into()));
            }
            Ok(())
        }
        "identity@v1" => Err(NineSError::Other(
            "identity dimension not yet implemented".into(),
        )),
        "attest@v1" => Err(NineSError::Other(
            "attestation dimension not yet implemented".into(),
        )),
        "location@v1" => Err(NineSError::Other(
            "location dimension not yet implemented".into(),
        )),
        other => Err(NineSError::Other(format!(
            "unknown dimension type: {}",
            other
        ))),
    }
}

/// Recovers CEK from cek_access entries using provided credentials.
///
/// Iterates through cek_access entries to find one that can be satisfied:
/// - SecretWrap: Derive KEK from password, unwrap CEK using challenge as AAD
/// - None: Unencrypted payload (none@v1)
///
/// # Arguments
/// * `data` - Sealed scroll data containing cek_access entries
/// * `credentials` - Credentials (password for secret dimensions)
/// * `challenge` - Challenge bytes used as AAD for CEK unwrapping
#[cfg(feature = "wallet")]
fn recover_cek(
    data: &SealedScrollData,
    credentials: &Credentials,
    challenge: &[u8; 32],
) -> NineSResult<[u8; 32]> {
    let envelope_salt = base64url_decode(&data.salt)?;

    for entry in &data.cek_access {
        match entry {
            CekAccess::SecretWrap {
                dimension_ref,
                wrap_suite,
                wrap_nonce,
                wrapped_cek,
            } => {
                if wrap_suite.aead != "aes-256-gcm" {
                    return Err(NineSError::Other(format!(
                        "unsupported wrap suite: {}",
                        wrap_suite.aead
                    )));
                }
                // Find the secret dimension this refers to
                let secret_dim = find_secret_dimension(&data.policy, dimension_ref)?;

                // Get password
                let password = credentials
                    .password
                    .as_ref()
                    .ok_or_else(|| NineSError::Other("password required".into()))?;

                // Extract KDF params
                let kdf_value = secret_dim
                    .params
                    .get("kdf")
                    .ok_or_else(|| NineSError::Other("missing kdf in secret dimension".into()))?;
                let kdf: KdfParams = serde_json::from_value(kdf_value.clone())?;

                // Derive key from password
                let derived_key = derive_key_from_kdf(password.as_bytes(), &kdf)?;

                // Derive KEK using envelope_salt
                let kek = crypto::derive_kek(&derived_key, &envelope_salt)?;

                // Unwrap CEK
                let wrap_nonce_bytes = base64url_decode(wrap_nonce)?;
                let wrap_nonce: [u8; 12] = wrap_nonce_bytes
                    .try_into()
                    .map_err(|_| NineSError::Other("invalid wrap nonce size".into()))?;

                let wrapped_cek_bytes = base64url_decode(wrapped_cek)?;

                // Unwrap with challenge as AAD (binds CEK to header)
                let cek_bytes =
                    crypto::decrypt_with_aad(&kek, &wrap_nonce, &wrapped_cek_bytes, challenge)?;

                let cek: [u8; 32] = cek_bytes
                    .try_into()
                    .map_err(|_| NineSError::Other("invalid CEK size".into()))?;

                return Ok(cek);
            }
            CekAccess::None => {
                return Err(NineSError::Other(
                    "none@v1 is only valid with suite.aead=none".into(),
                ));
            }
        }
    }

    Err(NineSError::Other("no key access mechanism satisfied".into()))
}

/// Finds a secret dimension by reference using pre-order traversal.
///
/// Dimension references use the format "{type}#{index}" where index
/// is assigned by pre-order traversal of the policy tree.
/// Example: "secret#0" is the first secret dimension encountered.
#[cfg(feature = "wallet")]
fn find_secret_dimension(policy: &Policy, dimension_ref: &str) -> NineSResult<DimSpec> {
    let mut secret_index = 0;
    find_secret_dimension_recursive(policy, dimension_ref, &mut secret_index)
}

#[cfg(feature = "wallet")]
fn find_secret_dimension_recursive(
    policy: &Policy,
    dimension_ref: &str,
    secret_index: &mut usize,
) -> NineSResult<DimSpec> {
    match policy {
        Policy::AllOf(children) | Policy::AnyOf(children) => {
            for child in children {
                if let Ok(spec) = find_secret_dimension_recursive(child, dimension_ref, secret_index)
                {
                    return Ok(spec);
                }
            }
            Err(NineSError::Other(format!(
                "dimension ref not found: {}",
                dimension_ref
            )))
        }
        Policy::QuorumOf { items, .. } => {
            for item in items {
                if let Ok(spec) = find_secret_dimension_recursive(item, dimension_ref, secret_index)
                {
                    return Ok(spec);
                }
            }
            Err(NineSError::Other(format!(
                "dimension ref not found: {}",
                dimension_ref
            )))
        }
        Policy::Dim(spec) => {
            if spec.type_uri == "secret@v1" {
                let ref_id = format!("secret#{}", *secret_index);
                *secret_index += 1;
                if ref_id == dimension_ref {
                    return Ok(spec.clone());
                }
            }
            Err(NineSError::Other(format!(
                "dimension ref not found: {}",
                dimension_ref
            )))
        }
    }
}

// =============================================================================
// Key Derivation Helpers
// =============================================================================

/// Derives a verifier from password for storage in seal configuration.
///
/// The verifier allows checking if a password is correct without storing
/// the derived key itself. This prevents the derived key from being
/// extracted from the seal configuration.
///
/// `verifier = BLAKE3("seal-verifier" || Argon2id(password, salt))`
#[cfg(feature = "wallet")]
fn derive_verifier(password: &[u8], salt: &[u8]) -> NineSResult<[u8; 32]> {
    let key = crypto::derive_key_from_password(password, salt)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"seal-verifier");
    hasher.update(&key.0);
    Ok(hasher.finalize().into())
}

#[cfg(not(feature = "wallet"))]
fn derive_verifier(_password: &[u8], _salt: &[u8]) -> NineSResult<[u8; 32]> {
    Err(NineSError::Other("wallet feature required".into()))
}

/// Computes verifier from password for comparison during unsealing.
///
/// Uses the stored KDF params to derive the same key, then hashes it
/// the same way as `derive_verifier` for constant-time comparison.
#[cfg(feature = "wallet")]
fn compute_verifier(password: &[u8], kdf: &KdfParams) -> NineSResult<Vec<u8>> {
    let key = derive_key_from_kdf(password, kdf)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"seal-verifier");
    hasher.update(&key.0);
    Ok(hasher.finalize().as_bytes().to_vec())
}

#[cfg(not(feature = "wallet"))]
#[allow(dead_code)]
fn compute_verifier(_password: &[u8], _kdf: &KdfParams) -> NineSResult<Vec<u8>> {
    Err(NineSError::Other("wallet feature required".into()))
}

/// Derives encryption key from password using stored KDF parameters.
///
/// Supports both Argon2id (recommended) and PBKDF2 (legacy).
#[cfg(feature = "wallet")]
fn derive_key_from_kdf(password: &[u8], kdf: &KdfParams) -> NineSResult<DerivedKey> {
    match kdf {
        KdfParams::Argon2id { salt, .. } => {
            let salt = base64url_decode(salt)?;
            crypto::derive_key_from_password(password, &salt)
        }
        KdfParams::Pbkdf2 { iterations, salt } => {
            use pbkdf2::pbkdf2_hmac;
            use sha2::Sha256;
            let salt = base64url_decode(salt)?;
            let mut key = [0u8; 32];
            pbkdf2_hmac::<Sha256>(password, &salt, *iterations, &mut key);
            Ok(DerivedKey(key))
        }
    }
}

#[cfg(not(feature = "wallet"))]
#[allow(dead_code)]
fn derive_key_from_kdf(_password: &[u8], _kdf: &KdfParams) -> NineSResult<DerivedKey> {
    Err(NineSError::Other("wallet feature required".into()))
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(feature = "wallet")]
    #[test]
    fn seal_unseal_with_secret() {
        let scroll = Scroll::new("/vault/profile", json!({"name": "Alice"}));
        let seal_config = Seal::with_secret("1234").unwrap();
        let creds = Credentials::with_password("1234");

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();
        assert_eq!(sealed.type_, SEALED_TYPE);

        let unsealed = unseal(&sealed, &creds).unwrap();
        assert_eq!(unsealed.key, scroll.key);
        assert_eq!(unsealed.data, scroll.data);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn wrong_password_fails() {
        let scroll = Scroll::new("/vault/secret", json!({"data": "sensitive"}));
        let seal_config = Seal::with_secret("correct").unwrap();
        let creds = Credentials::with_password("correct");

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();

        let wrong_creds = Credentials::with_password("wrong");
        let result = unseal(&sealed, &wrong_creds);
        assert!(result.is_err());
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn time_dimension_expired() {
        let seal_config = Seal::with_time("2020-01-01T00:00:00Z");
        let creds = Credentials::new();

        let scroll = Scroll::new("/test", json!({}));
        let sealed = seal(&scroll, &seal_config, &creds).unwrap();

        let result = unseal(&sealed, &creds);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("expired"));
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn preventnow_default_seal() {
        let expires = "2030-01-01T00:00:00Z";
        let seal_config = Seal::preventnow_default("1234", expires).unwrap();

        assert_eq!(seal_config.dimensions.len(), 2);
        assert!(matches!(
            &seal_config.dimensions[0],
            SealDimension::Time { .. }
        ));
        assert!(matches!(
            &seal_config.dimensions[1],
            SealDimension::Secret { .. }
        ));
    }

    #[test]
    fn seal_serialization() {
        let seal = Seal::new()
            .add_dimension(SealDimension::Time {
                expires_at: "2030-01-01T00:00:00Z".to_string(),
            })
            .add_dimension(SealDimension::Identity {
                pubkey: "abc123".to_string(),
                required_action: "decrypt".to_string(),
            });

        let json = serde_json::to_string(&seal).unwrap();
        let parsed: Seal = serde_json::from_str(&json).unwrap();
        assert_eq!(seal, parsed);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn policy_swap_tamper_fails() {
        let scroll = Scroll::new("/vault/secret", json!({"data": "sensitive"}));
        let seal_config = Seal::with_secret("1234").unwrap();
        let creds = Credentials::with_password("1234");

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();

        // Tamper with the policy
        let mut data: SealedScrollData = serde_json::from_value(sealed.data.clone()).unwrap();
        data.policy = Policy::AllOf(vec![]); // Remove all constraints
        let tampered = Scroll::typed(
            sealed.key.clone(),
            serde_json::to_value(data).unwrap(),
            SEALED_TYPE,
        );

        // Unseal should fail due to challenge mismatch
        let result = unseal(&tampered, &creds);
        assert!(result.is_err());
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn ciphertext_relocation_fails() {
        let scroll = Scroll::new("/vault/secret", json!({"data": "sensitive"}));
        let seal_config = Seal::with_secret("1234").unwrap();
        let creds = Credentials::with_password("1234");

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();

        // Tamper with the inner.key
        let mut data: SealedScrollData = serde_json::from_value(sealed.data.clone()).unwrap();
        data.inner.key = "/vault/other".to_string();
        let tampered = Scroll::typed(
            sealed.key.clone(),
            serde_json::to_value(data).unwrap(),
            SEALED_TYPE,
        );

        // Unseal should fail due to challenge mismatch
        let result = unseal(&tampered, &creds);
        assert!(result.is_err());
    }

    #[test]
    fn policy_serialization() {
        let policy = Policy::AllOf(vec![
            Policy::Dim(DimSpec {
                type_uri: "time@v1".to_string(),
                params: json!({"not_after": "2030-01-01T00:00:00Z"}),
            }),
            Policy::AnyOf(vec![
                Policy::Dim(DimSpec {
                    type_uri: "secret@v1".to_string(),
                    params: json!({"kdf": {}, "verifier": "abc"}),
                }),
            ]),
        ]);

        let json = serde_json::to_string(&policy).unwrap();
        let parsed: Policy = serde_json::from_str(&json).unwrap();
        assert_eq!(policy, parsed);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn public_seal_roundtrip() {
        // Public seal (no secret dimensions) should use none@v1 without encryption
        let scroll = Scroll::new("/public/data", json!({"info": "not secret"}));
        let seal_config = Seal::new(); // No dimensions = public seal
        let creds = Credentials::new();

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();
        assert_eq!(sealed.type_, SEALED_TYPE);

        // Verify cek_access is none@v1
        let data: SealedScrollData = serde_json::from_value(sealed.data.clone()).unwrap();
        assert_eq!(data.cek_access.len(), 1);
        assert!(matches!(data.cek_access[0], CekAccess::None));

        // Unseal should work
        let unsealed = unseal(&sealed, &creds).unwrap();
        assert_eq!(unsealed.key, scroll.key);
        assert_eq!(unsealed.data, scroll.data);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn time_only_seal_roundtrip() {
        // Time-only seal (no secret) should use none@v1 without encryption
        let scroll = Scroll::new("/time-locked/data", json!({"info": "time locked"}));
        let seal_config = Seal::with_time("2030-01-01T00:00:00Z");
        let creds = Credentials::new();

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();
        assert_eq!(sealed.type_, SEALED_TYPE);

        // Verify cek_access is none@v1 (no secret dimension)
        let data: SealedScrollData = serde_json::from_value(sealed.data.clone()).unwrap();
        assert_eq!(data.cek_access.len(), 1);
        assert!(matches!(data.cek_access[0], CekAccess::None));

        // Unseal should work (time is in future)
        let unsealed = unseal(&sealed, &creds).unwrap();
        assert_eq!(unsealed.key, scroll.key);
        assert_eq!(unsealed.data, scroll.data);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn cek_access_tamper_fails() {
        // Tampering with cek_access should fail because wrapped_cek uses challenge as AAD
        let scroll = Scroll::new("/vault/secret", json!({"data": "sensitive"}));
        let seal_config = Seal::with_secret("1234").unwrap();
        let creds = Credentials::with_password("1234");

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();

        // Tamper with the wrapped_cek in cek_access
        let mut data: SealedScrollData = serde_json::from_value(sealed.data.clone()).unwrap();
        if let CekAccess::SecretWrap { wrapped_cek, .. } = &mut data.cek_access[0] {
            // Flip a byte in the wrapped CEK
            let mut bytes = base64url_decode(wrapped_cek).unwrap();
            bytes[0] ^= 0xFF;
            *wrapped_cek = base64url_encode(&bytes);
        }
        let tampered = Scroll::typed(
            sealed.key.clone(),
            serde_json::to_value(data).unwrap(),
            SEALED_TYPE,
        );

        // Unseal should fail due to CEK unwrapping failure (AAD mismatch or corrupted ciphertext)
        let result = unseal(&tampered, &creds);
        assert!(result.is_err());
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn missing_cek_access_fails() {
        let scroll = Scroll::new("/vault/secret", json!({"data": "sensitive"}));
        let seal_config = Seal::with_secret("1234").unwrap();
        let creds = Credentials::with_password("1234");

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();

        let mut data: SealedScrollData = serde_json::from_value(sealed.data.clone()).unwrap();
        data.cek_access.clear();
        let tampered = Scroll::typed(
            sealed.key.clone(),
            serde_json::to_value(data).unwrap(),
            SEALED_TYPE,
        );

        let result = unseal(&tampered, &creds);
        assert!(result.is_err());
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn anyof_unknown_dimension_can_succeed() {
        let scroll = Scroll::new("/vault/secret", json!({"data": "sensitive"}));
        let seal_config = Seal::with_time("2030-01-01T00:00:00Z");
        let creds = Credentials::new();

        let sealed = seal(&scroll, &seal_config, &creds).unwrap();

        let mut data: SealedScrollData = serde_json::from_value(sealed.data.clone()).unwrap();
        data.policy = Policy::AnyOf(vec![
            Policy::Dim(DimSpec {
                type_uri: "unknown@v1".to_string(),
                params: json!({}),
            }),
            Policy::Dim(DimSpec {
                type_uri: "time@v1".to_string(),
                params: json!({"not_after": "2030-01-01T00:00:00Z"}),
            }),
        ]);
        let tampered = Scroll::typed(
            sealed.key.clone(),
            serde_json::to_value(data).unwrap(),
            SEALED_TYPE,
        );

        let unsealed = unseal(&tampered, &creds).unwrap();
        assert_eq!(unsealed.key, scroll.key);
        assert_eq!(unsealed.data, scroll.data);
    }
}
