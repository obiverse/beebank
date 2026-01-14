//! Encrypted 9S Store implementation.
//!
//! Provides the storage layer for the 9S protocol with:
//! - Encrypted scrolls with AES-256-GCM
//! - Patch history for time-travel
//! - N-dimensional sealing (PNIP-0011)
//! - Keychain-first architecture (PNIP-0010)
//! - SQLite backend (feature: `sqlite`)

pub mod anchor;
#[cfg(not(target_arch = "wasm32"))]
pub mod backend;
pub mod crypto;
#[cfg(not(target_arch = "wasm32"))]
pub mod history;
#[cfg(not(target_arch = "wasm32"))]
pub mod keychain;
pub mod patch;
pub mod seal;
pub mod sealed;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub mod sqlite;
#[cfg(not(target_arch = "wasm32"))]
pub mod store;

#[cfg(not(target_arch = "wasm32"))]
pub use keychain::{AuthConfig, AuthRequirement, AuthToken, Keychain, KeyPath, Protocol, SecureStorage, SeedId, VaultAuth};
#[cfg(all(feature = "wallet", not(target_arch = "wasm32")))]
pub use keychain::{FileStorage, GenericKeychain, PersistentKeychain, SoftwareKeychain};
#[cfg(all(feature = "wallet", not(target_arch = "wasm32"), any(target_os = "ios", target_os = "macos")))]
pub use keychain::{AppleKeychain, AppleKeychainStorage, MigrationResult, migrate_to_apple_keychain};
#[cfg(all(feature = "wallet", not(target_arch = "wasm32"), target_os = "android"))]
pub use keychain::{AndroidKeychain, AndroidKeystoreStorage};
pub use seal::{
    Credentials, Seal, SealDimension, KdfParams,
    // PNIP-0011 types
    Policy, DimSpec, CryptoSuite, WrapSuite, InnerMeta, CekAccess, SealedScrollData,
};
pub use sealed::SealedScroll;
#[cfg(all(feature = "sqlite", not(target_arch = "wasm32")))]
pub use sqlite::SqliteNamespace;
#[cfg(not(target_arch = "wasm32"))]
pub use store::Store;
