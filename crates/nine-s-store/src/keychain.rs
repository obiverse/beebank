//! Keychain Adapter (PNIP-0010).
//!
//! Keys never leave the secure enclave. Beebank IS the keychain interface.
//!
//! # The Civil Crypto Philosophy
//!
//! > "Make crypto invisible like TCP on the internet."
//!
//! Users interact with PIN and biometrics. They never see:
//! - BIP39 mnemonics (unless exporting for backup)
//! - Private keys
//! - Signatures
//! - Hashes
//!
//! # Architecture: Parametric Modules (OCaml Functor Pattern)
//!
//! The keychain uses a parametric design where crypto logic is decoupled from storage:
//!
//! ```text
//! ┌─────────────────────────────────────────────────┐
//! │             GenericKeychain<S>                  │
//! │  (BIP39, Ed25519, AES-GCM, HKDF - all crypto)   │
//! └─────────────────────────────────────────────────┘
//!                        │
//!                        ▼
//! ┌─────────────────────────────────────────────────┐
//! │            SecureStorage trait                  │
//! │    store() / load() / delete() / exists()      │
//! └─────────────────────────────────────────────────┘
//!          │              │              │
//!          ▼              ▼              ▼
//!    FileStorage    iOSKeychain    AndroidKeystore
//!    (dev/test)     (production)   (production)
//! ```
//!
//! This allows swapping storage backends without touching crypto code.
//! Like OCaml functors: `module PersistentKeychain = GenericKeychain(FileStorage)`

use nine_s_core::errors::{NineSError, NineSResult};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

// =============================================================================
// SecureStorage Trait - Platform-Specific Storage Backend
// =============================================================================

/// Secure storage backend trait for platform-specific implementations.
///
/// This trait abstracts the storage layer, allowing the same crypto logic
/// to work with different backends:
/// - `FileStorage`: File-based (development/testing)
/// - `iOSKeychainStorage`: iOS Keychain Services (production)
/// - `AndroidKeystoreStorage`: Android Keystore (production)
///
/// # Sync Parameter
///
/// The `sync` parameter on `store()` indicates whether the data should be
/// synchronized across devices (e.g., iCloud Keychain, Google Backup).
/// File-based storage ignores this parameter.
pub trait SecureStorage: Send + Sync {
    /// Store data under a key.
    ///
    /// If `sync` is true, the storage backend should enable cross-device
    /// synchronization (e.g., iCloud Keychain with `kSecAttrSynchronizable`).
    fn store(&self, key: &str, data: &[u8], sync: bool) -> NineSResult<()>;

    /// Load data for a key. Returns None if key doesn't exist.
    fn load(&self, key: &str) -> NineSResult<Option<Vec<u8>>>;

    /// Delete data for a key.
    fn delete(&self, key: &str) -> NineSResult<()>;

    /// Check if a key exists.
    fn exists(&self, key: &str) -> NineSResult<bool>;
}

// =============================================================================
// FileStorage - File-Based Storage Backend (Development/Testing)
// =============================================================================

/// File-based secure storage for development and testing.
///
/// Stores data as files in a directory structure:
/// ```text
/// {base_dir}/
///   seed.enc       - Encrypted master seed
///   mnemonic.enc   - Encrypted BIP39 mnemonic
///   device.salt    - Device-unique salt for key derivation
/// ```
///
/// **Note**: The `sync` parameter is ignored since file storage
/// doesn't support cross-device synchronization.
#[cfg(feature = "wallet")]
pub struct FileStorage {
    base_dir: PathBuf,
}

#[cfg(feature = "wallet")]
impl FileStorage {
    /// Creates a new file storage at the specified directory.
    pub fn new(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }

    /// Creates file storage using NINE_S_ROOT environment variable.
    pub fn from_env() -> NineSResult<Self> {
        let root = Self::resolve_root()?;
        Ok(Self::new(root.join("keychain")))
    }

    /// Resolves the root directory (same logic as Store).
    fn resolve_root() -> NineSResult<PathBuf> {
        if let Some(root) = std::env::var_os("NINE_S_ROOT") {
            return Ok(PathBuf::from(root));
        }
        if let Some(home) = std::env::var_os("HOME") {
            return Ok(PathBuf::from(home).join(".nine-s"));
        }
        Ok(std::env::current_dir()?.join(".nine-s"))
    }

    /// Returns the file path for a given key.
    fn key_path(&self, key: &str) -> PathBuf {
        // Sanitize key to be a valid filename
        let safe_key = key.replace(['/', '\\', ':'], "_");
        self.base_dir.join(safe_key)
    }
}

#[cfg(feature = "wallet")]
impl SecureStorage for FileStorage {
    fn store(&self, key: &str, data: &[u8], _sync: bool) -> NineSResult<()> {
        use std::fs;

        use std::io::Write;

        fs::create_dir_all(&self.base_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.base_dir, fs::Permissions::from_mode(0o700))?;
        }

        // The only copy of a wallet key: it must survive a crash or power cut
        // mid-write. Temp file (owner-only, 0600) → fsync → rename → fsync dir.
        let mut temp = tempfile::NamedTempFile::new_in(&self.base_dir)?;
        temp.write_all(data)?;
        temp.as_file().sync_all()?;
        temp.persist(self.key_path(key))
            .map_err(|e| NineSError::Other(format!("keychain rename failed: {e}")))?;
        #[cfg(unix)]
        fs::File::open(&self.base_dir)?.sync_all()?;

        Ok(())
    }

    fn load(&self, key: &str) -> NineSResult<Option<Vec<u8>>> {
        use std::fs;

        let path = self.key_path(key);
        if !path.exists() {
            return Ok(None);
        }

        let data = fs::read(&path)?;
        Ok(Some(data))
    }

    fn delete(&self, key: &str) -> NineSResult<()> {
        use std::fs;

        let path = self.key_path(key);
        if path.exists() {
            fs::remove_file(&path)?;
        }
        Ok(())
    }

    fn exists(&self, key: &str) -> NineSResult<bool> {
        Ok(self.key_path(key).exists())
    }
}

// =============================================================================
// AppleKeychainStorage - iOS/macOS Keychain Services Backend
// =============================================================================

/// Apple Keychain Services storage backend for iOS and macOS.
///
/// Uses the Security framework to store data in the system keychain with
/// optional iCloud Keychain synchronization.
///
/// # iCloud Sync
///
/// When `sync: true` is passed to `store()`, the item is marked with
/// `kSecAttrSynchronizable = true`, enabling automatic sync via iCloud Keychain.
/// This provides seamless cross-device backup and recovery.
///
/// # Security Attributes
///
/// Items are stored with `kSecAttrAccessibleAfterFirstUnlock`, meaning they're
/// available after the device is unlocked once after boot. This provides a good
/// balance between security and usability.
#[cfg(any(target_os = "ios", target_os = "macos"))]
pub struct AppleKeychainStorage {
    /// Service identifier (e.g., "com.obiverse.preventnow")
    service: String,
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
impl AppleKeychainStorage {
    /// Creates a new Apple Keychain storage with the given service identifier.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// Creates storage with the default PreventNow service identifier.
    pub fn preventnow() -> Self {
        Self::new("com.obiverse.preventnow")
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
impl SecureStorage for AppleKeychainStorage {
    fn store(&self, key: &str, data: &[u8], sync: bool) -> NineSResult<()> {
        // Use low-level Security framework APIs for full iCloud sync control.
        //
        // Key attributes:
        // - kSecAttrSynchronizable: true → iCloud Keychain sync (cross-device backup)
        // - kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlock
        //   → Available after device unlocked once (good security/usability balance)
        //
        // This is the "Civil Crypto" magic: Apple handles backup invisibly.
        use core_foundation::base::TCFType;
        use core_foundation::boolean::CFBoolean;
        use core_foundation::data::CFData;
        use core_foundation::dictionary::CFMutableDictionary;
        use core_foundation::string::CFString;
        use security_framework_sys::item::{
            kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
            kSecClassGenericPassword, kSecValueData,
        };
        use security_framework_sys::keychain_item::{SecItemAdd, SecItemDelete};

        // Delete any existing items (both synced and non-synced variants).
        // We need to try both because iOS keychain won't match items with
        // kSecAttrSynchronizable unless the query specifies the same value.
        unsafe {
            // First, delete any synced items (kSecAttrSynchronizable = true)
            let mut delete_sync = CFMutableDictionary::new();
            delete_sync.add(
                &(kSecClass as *const _),
                &(kSecClassGenericPassword as *const _),
            );
            let service_cf = CFString::new(&self.service);
            delete_sync.add(&(kSecAttrService as *const _), &service_cf.as_CFTypeRef());
            let account_cf = CFString::new(key);
            delete_sync.add(&(kSecAttrAccount as *const _), &account_cf.as_CFTypeRef());
            delete_sync.add(
                &(kSecAttrSynchronizable as *const _),
                &CFBoolean::true_value().as_CFTypeRef(),
            );
            let _ = SecItemDelete(delete_sync.as_concrete_TypeRef());

            // Then, delete any non-synced items (kSecAttrSynchronizable = false)
            let mut delete_nosync = CFMutableDictionary::new();
            delete_nosync.add(
                &(kSecClass as *const _),
                &(kSecClassGenericPassword as *const _),
            );
            let service_cf2 = CFString::new(&self.service);
            delete_nosync.add(&(kSecAttrService as *const _), &service_cf2.as_CFTypeRef());
            let account_cf2 = CFString::new(key);
            delete_nosync.add(&(kSecAttrAccount as *const _), &account_cf2.as_CFTypeRef());
            delete_nosync.add(
                &(kSecAttrSynchronizable as *const _),
                &CFBoolean::false_value().as_CFTypeRef(),
            );
            let _ = SecItemDelete(delete_nosync.as_concrete_TypeRef());

            // Finally, try without kSecAttrSynchronizable for legacy items
            let mut delete_any = CFMutableDictionary::new();
            delete_any.add(
                &(kSecClass as *const _),
                &(kSecClassGenericPassword as *const _),
            );
            let service_cf3 = CFString::new(&self.service);
            delete_any.add(&(kSecAttrService as *const _), &service_cf3.as_CFTypeRef());
            let account_cf3 = CFString::new(key);
            delete_any.add(&(kSecAttrAccount as *const _), &account_cf3.as_CFTypeRef());
            let _ = SecItemDelete(delete_any.as_concrete_TypeRef());
        }

        // Build add dictionary with full iCloud sync control
        let mut add_dict = CFMutableDictionary::new();
        unsafe {
            // Item class: generic password
            add_dict.add(
                &(kSecClass as *const _),
                &(kSecClassGenericPassword as *const _),
            );

            // Service identifier
            let service_cf = CFString::new(&self.service);
            add_dict.add(&(kSecAttrService as *const _), &service_cf.as_CFTypeRef());

            // Account name (our key)
            let account_cf = CFString::new(key);
            add_dict.add(&(kSecAttrAccount as *const _), &account_cf.as_CFTypeRef());

            // The actual data
            let data_cf = CFData::from_buffer(data);
            add_dict.add(&(kSecValueData as *const _), &data_cf.as_CFTypeRef());

            // iCloud Keychain sync: the magic for cross-device backup
            // When true, Apple automatically syncs this item via iCloud Keychain
            // to all devices signed into the same Apple ID.
            let sync_cf = if sync {
                CFBoolean::true_value()
            } else {
                CFBoolean::false_value()
            };
            add_dict.add(
                &(kSecAttrSynchronizable as *const _),
                &sync_cf.as_CFTypeRef(),
            );

            // Accessibility: available after first unlock
            // This is secure but usable - item accessible after device unlocked once after boot.
            // kSecAttrAccessible is not exported by security-framework-sys, so we use the
            // raw CFString key. The value "ck" = kSecAttrAccessibleAfterFirstUnlock.
            let accessible_key = CFString::from_static_string("pdmn");
            let accessible_val = CFString::from_static_string("ck");
            add_dict.add(
                &accessible_key.as_CFTypeRef(),
                &accessible_val.as_CFTypeRef(),
            );

            // Add the item
            let status = SecItemAdd(add_dict.as_concrete_TypeRef(), std::ptr::null_mut());
            if status != 0 {
                return Err(nine_s_core::errors::NineSError::Other(format!(
                    "keychain store failed: OSStatus {status}"
                )));
            }
        }

        Ok(())
    }

    fn load(&self, key: &str) -> NineSResult<Option<Vec<u8>>> {
        // Use low-level API for consistency with store()
        // IMPORTANT: Items stored with kSecAttrSynchronizable = true won't be found
        // unless the query also specifies kSecAttrSynchronizable. We try both.
        use core_foundation::base::{CFTypeRef, TCFType};
        use core_foundation::boolean::CFBoolean;
        use core_foundation::data::CFData;
        use core_foundation::dictionary::CFMutableDictionary;
        use core_foundation::number::CFNumber;
        use core_foundation::string::CFString;
        use security_framework_sys::item::{
            kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
            kSecClassGenericPassword, kSecMatchLimit, kSecReturnData,
        };
        use security_framework_sys::keychain_item::SecItemCopyMatching;

        // Helper to build and execute a query
        let try_query = |sync_value: Option<bool>| -> NineSResult<Option<Vec<u8>>> {
            let mut query = CFMutableDictionary::new();
            unsafe {
                query.add(
                    &(kSecClass as *const _),
                    &(kSecClassGenericPassword as *const _),
                );

                let service_cf = CFString::new(&self.service);
                query.add(&(kSecAttrService as *const _), &service_cf.as_CFTypeRef());

                let account_cf = CFString::new(key);
                query.add(&(kSecAttrAccount as *const _), &account_cf.as_CFTypeRef());

                // Add kSecAttrSynchronizable if specified
                if let Some(sync) = sync_value {
                    let sync_cf = if sync {
                        CFBoolean::true_value()
                    } else {
                        CFBoolean::false_value()
                    };
                    query.add(
                        &(kSecAttrSynchronizable as *const _),
                        &sync_cf.as_CFTypeRef(),
                    );
                }

                // Return the data
                query.add(
                    &(kSecReturnData as *const _),
                    &CFBoolean::true_value().as_CFTypeRef(),
                );

                // Only one result (kSecMatchLimitOne = CFNumber(1))
                let one = CFNumber::from(1i32);
                query.add(&(kSecMatchLimit as *const _), &one.as_CFTypeRef());

                let mut result: CFTypeRef = std::ptr::null();
                let status = SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result);

                if status == -25300 {
                    // errSecItemNotFound
                    return Ok(None);
                }
                if status != 0 {
                    return Err(nine_s_core::errors::NineSError::Other(format!(
                        "keychain load failed: OSStatus {status}"
                    )));
                }

                if result.is_null() {
                    return Ok(None);
                }

                // Convert CFData to Vec<u8>
                let data = CFData::wrap_under_create_rule(result as _);
                Ok(Some(data.to_vec()))
            }
        };

        // Try synced items first (most common case for our data)
        if let Some(data) = try_query(Some(true))? {
            return Ok(Some(data));
        }

        // Try non-synced items
        if let Some(data) = try_query(Some(false))? {
            return Ok(Some(data));
        }

        // Try without specifying sync (legacy items)
        try_query(None)
    }

    fn delete(&self, key: &str) -> NineSResult<()> {
        use core_foundation::base::TCFType;
        use core_foundation::boolean::CFBoolean;
        use core_foundation::dictionary::CFMutableDictionary;
        use core_foundation::string::CFString;
        use security_framework_sys::item::{
            kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
            kSecClassGenericPassword,
        };
        use security_framework_sys::keychain_item::SecItemDelete;

        // Helper to try delete with specific sync setting
        let try_delete = |sync: Option<bool>| -> i32 {
            let mut query = CFMutableDictionary::new();
            unsafe {
                query.add(
                    &(kSecClass as *const _),
                    &(kSecClassGenericPassword as *const _),
                );

                let service_cf = CFString::new(&self.service);
                query.add(&(kSecAttrService as *const _), &service_cf.as_CFTypeRef());

                let account_cf = CFString::new(key);
                query.add(&(kSecAttrAccount as *const _), &account_cf.as_CFTypeRef());

                // Add sync attribute if specified
                if let Some(sync_value) = sync {
                    let sync_cf = if sync_value {
                        CFBoolean::true_value()
                    } else {
                        CFBoolean::false_value()
                    };
                    query.add(
                        &(kSecAttrSynchronizable as *const _),
                        &sync_cf.as_CFTypeRef(),
                    );
                }

                SecItemDelete(query.as_concrete_TypeRef())
            }
        };

        // Try to delete synced items first (most common for our data)
        let status1 = try_delete(Some(true));

        // Then try non-synced items
        let status2 = try_delete(Some(false));

        // Then try without specifying sync (legacy items)
        let status3 = try_delete(None);

        // If all deletions failed with errors (not "not found"), report the first non-trivial error
        // -25300 = errSecItemNotFound
        let all_not_found = (status1 == 0 || status1 == -25300)
            && (status2 == 0 || status2 == -25300)
            && (status3 == 0 || status3 == -25300);

        if !all_not_found {
            // Find first actual error
            for status in [status1, status2, status3] {
                if status != 0 && status != -25300 {
                    return Err(nine_s_core::errors::NineSError::Other(format!(
                        "keychain delete failed: OSStatus {status}"
                    )));
                }
            }
        }

        Ok(())
    }

    fn exists(&self, key: &str) -> NineSResult<bool> {
        // Just try to load - if we get Some, it exists
        self.load(key).map(|opt| opt.is_some())
    }
}

/// Type alias for Apple Keychain-backed keychain on iOS/macOS.
#[cfg(all(feature = "wallet", any(target_os = "ios", target_os = "macos")))]
pub type AppleKeychain = GenericKeychain<AppleKeychainStorage>;

// =============================================================================
// AndroidKeystoreStorage - Android Keystore Backend
// =============================================================================

/// Android Keystore storage backend.
///
/// Uses JNI to call a Kotlin helper class that wraps Android's EncryptedSharedPreferences.
/// This provides hardware-backed encryption via Android Keystore with optional Google Backup.
///
/// # Architecture
///
/// ```text
/// Rust (AndroidKeystoreStorage)
///   ↓ JNI call
/// Kotlin (SecureStorage helper class)
///   ↓
/// EncryptedSharedPreferences
///   ↓
/// Android Keystore (hardware-backed on supported devices)
/// ```
///
/// # Google Backup
///
/// When `sync: true` is passed to `store()`, the data is marked for Google Backup sync.
/// This enables automatic backup/restore when user signs into a new device with the same
/// Google account (similar to iCloud Keychain on iOS).
///
/// # Security
///
/// - Keys are stored in Android Keystore (StrongBox/TEE on supported devices)
/// - Data is encrypted with AES-GCM using keys from Keystore
/// - Keys never leave the secure hardware
#[cfg(target_os = "android")]
pub struct AndroidKeystoreStorage {
    /// JVM reference for making JNI calls
    jvm: jni::JavaVM,
    /// Preference file name (similar to iOS service identifier)
    preference_name: String,
}

#[cfg(target_os = "android")]
impl AndroidKeystoreStorage {
    /// Creates a new Android Keystore storage.
    ///
    /// # Arguments
    /// * `jvm` - JavaVM reference (obtained from JNI_OnLoad or activity)
    /// * `preference_name` - Name for the EncryptedSharedPreferences file
    pub fn new(jvm: jni::JavaVM, preference_name: impl Into<String>) -> Self {
        Self {
            jvm,
            preference_name: preference_name.into(),
        }
    }

    /// Creates storage with the default PreventNow preference name.
    pub fn preventnow(jvm: jni::JavaVM) -> Self {
        Self::new(jvm, "com.obiverse.preventnow.keychain")
    }

    /// Gets a JNI environment for the current thread.
    fn get_env(&self) -> NineSResult<jni::AttachGuard<'_>> {
        self.jvm
            .attach_current_thread()
            .map_err(|e| nine_s_core::errors::NineSError::Other(format!("JNI attach failed: {e}")))
    }
}

#[cfg(target_os = "android")]
impl SecureStorage for AndroidKeystoreStorage {
    fn store(&self, key: &str, data: &[u8], sync: bool) -> NineSResult<()> {
        use base64::Engine;
        use jni::objects::{JObject, JValue};

        let mut env = self.get_env()?;

        // Encode data as base64 for easy Java string handling
        let data_base64 = base64::engine::general_purpose::STANDARD.encode(data);

        // Create Java strings
        let j_pref_name = env.new_string(&self.preference_name).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("JNI string failed: {e}"))
        })?;
        let j_key = env.new_string(key).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("JNI string failed: {e}"))
        })?;
        let j_data = env.new_string(&data_base64).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("JNI string failed: {e}"))
        })?;

        // Call Kotlin helper: SecureStorage.store(context, prefName, key, data, sync)
        // The helper class must be registered in the app's Kotlin code
        let result = env.call_static_method(
            "com/obiverse/beebank/SecureStorage",
            "store",
            "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)V",
            &[
                JValue::Object(&j_pref_name),
                JValue::Object(&j_key),
                JValue::Object(&j_data),
                JValue::Bool(sync as u8),
            ],
        );

        match result {
            Ok(_) => Ok(()),
            Err(e) => {
                // Clear any pending exception
                let _ = env.exception_clear();
                Err(nine_s_core::errors::NineSError::Other(format!(
                    "Android keystore store failed: {e}"
                )))
            }
        }
    }

    fn load(&self, key: &str) -> NineSResult<Option<Vec<u8>>> {
        use base64::Engine;
        use jni::objects::{JObject, JValue};

        let mut env = self.get_env()?;

        // Create Java strings
        let j_pref_name = env.new_string(&self.preference_name).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("JNI string failed: {e}"))
        })?;
        let j_key = env.new_string(key).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("JNI string failed: {e}"))
        })?;

        // Call Kotlin helper: SecureStorage.load(prefName, key) -> String?
        let result = env.call_static_method(
            "com/obiverse/beebank/SecureStorage",
            "load",
            "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
            &[JValue::Object(&j_pref_name), JValue::Object(&j_key)],
        );

        match result {
            Ok(jvalue) => {
                let j_string = jvalue.l().map_err(|e| {
                    nine_s_core::errors::NineSError::Other(format!("JNI result failed: {e}"))
                })?;

                if j_string.is_null() {
                    return Ok(None);
                }

                // Convert Java string to Rust string
                let data_base64: String = env
                    .get_string((&j_string).into())
                    .map_err(|e| {
                        nine_s_core::errors::NineSError::Other(format!(
                            "JNI string get failed: {e}"
                        ))
                    })?
                    .into();

                // Decode base64
                let data = base64::engine::general_purpose::STANDARD
                    .decode(&data_base64)
                    .map_err(|e| {
                        nine_s_core::errors::NineSError::Other(format!("base64 decode failed: {e}"))
                    })?;

                Ok(Some(data))
            }
            Err(e) => {
                let _ = env.exception_clear();
                Err(nine_s_core::errors::NineSError::Other(format!(
                    "Android keystore load failed: {e}"
                )))
            }
        }
    }

    fn delete(&self, key: &str) -> NineSResult<()> {
        use jni::objects::{JObject, JValue};

        let mut env = self.get_env()?;

        let j_pref_name = env.new_string(&self.preference_name).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("JNI string failed: {e}"))
        })?;
        let j_key = env.new_string(key).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("JNI string failed: {e}"))
        })?;

        // Call Kotlin helper: SecureStorage.delete(prefName, key)
        let result = env.call_static_method(
            "com/obiverse/beebank/SecureStorage",
            "delete",
            "(Ljava/lang/String;Ljava/lang/String;)V",
            &[JValue::Object(&j_pref_name), JValue::Object(&j_key)],
        );

        match result {
            Ok(_) => Ok(()),
            Err(e) => {
                let _ = env.exception_clear();
                Err(nine_s_core::errors::NineSError::Other(format!(
                    "Android keystore delete failed: {e}"
                )))
            }
        }
    }

    fn exists(&self, key: &str) -> NineSResult<bool> {
        // Just try to load - if we get Some, it exists
        self.load(key).map(|opt| opt.is_some())
    }
}

/// Type alias for Android Keystore-backed keychain on Android.
#[cfg(all(feature = "wallet", target_os = "android"))]
pub type AndroidKeychain = GenericKeychain<AndroidKeystoreStorage>;

/// Opaque seed identifier (not the seed itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedId(pub [u8; 32]);

impl SeedId {
    /// Creates a SeedId from bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the seed ID as bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Key derivation paths following BIP32/BIP44.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyPath {
    /// Nostr signing key: m/44'/1237'/0'/0/0 (NIP-06)
    Nostr,
    /// Vault encryption key: m/44'/9999'/0'/0/0
    Vault,
    /// Sync key for device pairing: m/44'/9999'/0'/0/2
    Sync,
    /// General signing key: m/44'/9999'/0'/0/3
    Signing,
    /// Custom derivation path.
    Custom(String),
}

/// Protocol identifiers for deriving child seeds.
///
/// Layer 0 derives 64-byte child seeds for each protocol using HKDF.
/// Layer 1 receives these seeds and does protocol-specific derivation (BIP32, etc).
///
/// This keeps layer 0 pure and protocol-agnostic - no bitcoin/nostr crates needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Bitcoin mainnet (BIP32/BIP44/BIP84)
    Bitcoin,
    /// Bitcoin testnet
    BitcoinTestnet,
    /// Lightning Network
    Lightning,
    /// Nostr (NIP-06)
    Nostr,
    /// Liquid Network
    Liquid,
}

impl Protocol {
    /// Returns the HKDF info string for this protocol.
    /// Used as context separation for child seed derivation.
    pub fn hkdf_info(&self) -> &'static [u8] {
        match self {
            Protocol::Bitcoin => b"beebank/protocol/bitcoin/mainnet",
            Protocol::BitcoinTestnet => b"beebank/protocol/bitcoin/testnet",
            Protocol::Lightning => b"beebank/protocol/lightning",
            Protocol::Nostr => b"beebank/protocol/nostr",
            Protocol::Liquid => b"beebank/protocol/liquid",
        }
    }
}

impl KeyPath {
    /// Returns the BIP32 path string.
    pub fn path_string(&self) -> String {
        match self {
            KeyPath::Nostr => "m/44'/1237'/0'/0/0".to_string(),
            KeyPath::Vault => "m/44'/9999'/0'/0/0".to_string(),
            KeyPath::Sync => "m/44'/9999'/0'/0/2".to_string(),
            KeyPath::Signing => "m/44'/9999'/0'/0/3".to_string(),
            KeyPath::Custom(path) => path.clone(),
        }
    }
}

/// Authentication token for store access.
#[derive(Debug, Clone)]
pub enum AuthToken {
    /// Biometric authentication (Face ID / Touch ID / Fingerprint).
    Biometric,
    /// PIN-based authentication.
    Pin(String),
    /// Session already authenticated (within grace period).
    AlreadyUnlocked,
    /// No authentication (for unencrypted stores only).
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRequirement {
    None,
    Pin,
    Biometric,
    Any,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub seed_ops: AuthRequirement,
    pub export_mnemonic: AuthRequirement,
    pub encrypt: AuthRequirement,
    pub decrypt: AuthRequirement,
    pub sign: AuthRequirement,
    pub derive_protocol_seed: AuthRequirement,
    pub grace_period: Duration,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            seed_ops: AuthRequirement::None,
            export_mnemonic: AuthRequirement::Biometric,
            encrypt: AuthRequirement::None,
            decrypt: AuthRequirement::None,
            sign: AuthRequirement::None,
            derive_protocol_seed: AuthRequirement::None,
            grace_period: Duration::from_secs(300),
        }
    }
}

impl AuthConfig {
    pub fn for_all(requirement: AuthRequirement) -> Self {
        Self {
            seed_ops: requirement,
            export_mnemonic: requirement,
            encrypt: requirement,
            decrypt: requirement,
            sign: requirement,
            derive_protocol_seed: requirement,
            grace_period: Duration::from_secs(300),
        }
    }
}

/// Keychain adapter trait — platform-specific implementations.
///
/// Keys never leave the secure enclave / keystore. This trait defines
/// the operations that platform implementations must provide.
///
/// # Platform Implementations
///
/// | Platform | Implementation | Secure Element |
/// |----------|----------------|----------------|
/// | iOS | iOSKeychain | Secure Enclave |
/// | Android | AndroidKeychain | StrongBox/TEE |
/// | macOS | MacOSKeychain | Secure Enclave |
/// | Linux | SoftwareKeychain | File-based (dev only) |
pub trait Keychain: Send + Sync {
    /// Generate new sovereign seed in secure enclave.
    /// Returns opaque handle, not the seed itself.
    fn generate_seed(&self) -> NineSResult<SeedId>;

    /// Import seed from BIP39 mnemonic (for recovery).
    /// Mnemonic is consumed, seed stored in SE, handle returned.
    fn import_seed(&self, mnemonic: &str) -> NineSResult<SeedId>;

    /// Check if seed exists.
    fn has_seed(&self) -> NineSResult<bool>;

    /// Export mnemonic (requires biometric, one-time display).
    /// This is the ONLY way the seed ever leaves SE.
    fn export_mnemonic(&self) -> NineSResult<String>;

    /// Encrypt data using derived key (all in SE).
    /// Path is used as AAD and for key derivation context.
    fn encrypt(&self, path: &str, plaintext: &[u8]) -> NineSResult<Vec<u8>>;

    /// Decrypt data using derived key (all in SE).
    fn decrypt(&self, path: &str, ciphertext: &[u8]) -> NineSResult<Vec<u8>>;

    /// Sign data with derived key (for PConn, attestations).
    fn sign(&self, message: &[u8], key_path: KeyPath) -> NineSResult<[u8; 64]>;

    /// Verify signature (can use any pubkey, not just own).
    fn verify(&self, message: &[u8], signature: &[u8], pubkey: &[u8]) -> NineSResult<bool>;

    /// Get public key for a derivation path.
    fn public_key(&self, key_path: KeyPath) -> NineSResult<[u8; 32]>;

    /// Derive a 64-byte child seed for a protocol.
    ///
    /// This is the HD wallet primitive: master seed never leaves layer 0,
    /// only derived child seeds cross the boundary to layer 1.
    ///
    /// Layer 1 uses this as the BIP32 seed for protocol-specific derivation.
    /// Layer 0 remains pure - no bitcoin/nostr crates needed.
    ///
    /// Uses HKDF-SHA512 with protocol-specific info for domain separation.
    fn derive_protocol_seed(&self, protocol: Protocol) -> NineSResult<[u8; 64]>;
}

pub struct VaultAuth<K: Keychain> {
    keychain: K,
    config: AuthConfig,
    last_auth: Mutex<Option<Instant>>,
}

impl<K: Keychain> VaultAuth<K> {
    pub fn new(keychain: K, config: AuthConfig) -> Self {
        Self {
            keychain,
            config,
            last_auth: Mutex::new(None),
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    pub fn keychain(&self) -> &K {
        &self.keychain
    }

    pub fn into_inner(self) -> K {
        self.keychain
    }

    pub fn generate_seed(&self, token: &AuthToken) -> NineSResult<SeedId> {
        self.authorize(self.config.seed_ops, token)?;
        self.keychain.generate_seed()
    }

    pub fn import_seed(&self, token: &AuthToken, mnemonic: &str) -> NineSResult<SeedId> {
        self.authorize(self.config.seed_ops, token)?;
        self.keychain.import_seed(mnemonic)
    }

    pub fn has_seed(&self) -> NineSResult<bool> {
        self.keychain.has_seed()
    }

    pub fn export_mnemonic(&self, token: &AuthToken) -> NineSResult<String> {
        self.authorize(self.config.export_mnemonic, token)?;
        self.keychain.export_mnemonic()
    }

    pub fn encrypt(&self, token: &AuthToken, path: &str, plaintext: &[u8]) -> NineSResult<Vec<u8>> {
        self.authorize(self.config.encrypt, token)?;
        self.keychain.encrypt(path, plaintext)
    }

    pub fn decrypt(
        &self,
        token: &AuthToken,
        path: &str,
        ciphertext: &[u8],
    ) -> NineSResult<Vec<u8>> {
        self.authorize(self.config.decrypt, token)?;
        self.keychain.decrypt(path, ciphertext)
    }

    pub fn sign(
        &self,
        token: &AuthToken,
        message: &[u8],
        key_path: KeyPath,
    ) -> NineSResult<[u8; 64]> {
        self.authorize(self.config.sign, token)?;
        self.keychain.sign(message, key_path)
    }

    pub fn verify(&self, message: &[u8], signature: &[u8], pubkey: &[u8]) -> NineSResult<bool> {
        self.keychain.verify(message, signature, pubkey)
    }

    pub fn public_key(&self, key_path: KeyPath) -> NineSResult<[u8; 32]> {
        self.keychain.public_key(key_path)
    }

    pub fn derive_protocol_seed(
        &self,
        token: &AuthToken,
        protocol: Protocol,
    ) -> NineSResult<[u8; 64]> {
        self.authorize(self.config.derive_protocol_seed, token)?;
        self.keychain.derive_protocol_seed(protocol)
    }

    fn authorize(&self, requirement: AuthRequirement, token: &AuthToken) -> NineSResult<()> {
        if requirement == AuthRequirement::None {
            return Ok(());
        }

        let mut guard = self
            .last_auth
            .lock()
            .map_err(|_| NineSError::Other("auth lock poisoned".into()))?;
        let within_grace = guard
            .as_ref()
            .map(|t| t.elapsed() <= self.config.grace_period)
            .unwrap_or(false);

        let allowed = match requirement {
            AuthRequirement::None => true,
            AuthRequirement::Pin => {
                matches!(token, AuthToken::Pin(_))
                    || (within_grace && matches!(token, AuthToken::AlreadyUnlocked))
            }
            AuthRequirement::Biometric => {
                matches!(token, AuthToken::Biometric)
                    || (within_grace && matches!(token, AuthToken::AlreadyUnlocked))
            }
            AuthRequirement::Any => {
                matches!(token, AuthToken::Pin(_) | AuthToken::Biometric)
                    || (within_grace && matches!(token, AuthToken::AlreadyUnlocked))
            }
        };

        if !allowed {
            return Err(NineSError::Other("authentication required".into()));
        }

        if matches!(token, AuthToken::Pin(_) | AuthToken::Biometric) {
            *guard = Some(Instant::now());
        }

        Ok(())
    }
}

/// Software-based keychain for development and testing.
///
/// **WARNING**: This implementation stores keys in memory. It is NOT secure
/// for production use. Use platform-specific implementations for production.
#[cfg(feature = "wallet")]
pub struct SoftwareKeychain {
    seed: std::sync::RwLock<Option<[u8; 64]>>,
}

#[cfg(feature = "wallet")]
impl SoftwareKeychain {
    /// Creates a new software keychain.
    pub fn new() -> Self {
        Self {
            seed: std::sync::RwLock::new(None),
        }
    }

    /// Creates a keychain with an existing seed (for testing).
    pub fn with_seed(seed: [u8; 64]) -> Self {
        Self {
            seed: std::sync::RwLock::new(Some(seed)),
        }
    }

    fn get_seed(&self) -> NineSResult<[u8; 64]> {
        self.seed
            .read()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?
            .ok_or_else(|| nine_s_core::errors::NineSError::Other("no seed generated".into()))
    }
}

#[cfg(feature = "wallet")]
impl Default for SoftwareKeychain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "wallet")]
impl Keychain for SoftwareKeychain {
    fn generate_seed(&self) -> NineSResult<SeedId> {
        use rand::RngCore;

        let mut seed = [0u8; 64];
        rand::thread_rng().fill_bytes(&mut seed);

        let mut guard = self
            .seed
            .write()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
        *guard = Some(seed);

        // Return hash of seed as ID (not the seed itself)
        let id = blake3::hash(&seed);
        Ok(SeedId(*id.as_bytes()))
    }

    fn import_seed(&self, mnemonic: &str) -> NineSResult<SeedId> {
        use bip39::{Language, Mnemonic};

        let mnemonic = Mnemonic::parse_in(Language::English, mnemonic).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("invalid mnemonic: {e}"))
        })?;

        let seed = mnemonic.to_seed("");

        let mut guard = self
            .seed
            .write()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
        *guard = Some(seed);

        let id = blake3::hash(&seed);
        Ok(SeedId(*id.as_bytes()))
    }

    fn has_seed(&self) -> NineSResult<bool> {
        let guard = self
            .seed
            .read()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
        Ok(guard.is_some())
    }

    fn export_mnemonic(&self) -> NineSResult<String> {
        // In a real implementation, this would require biometric auth
        // For software keychain, we regenerate from entropy
        Err(nine_s_core::errors::NineSError::Other(
            "export_mnemonic not supported in software keychain".into(),
        ))
    }

    fn encrypt(&self, path: &str, plaintext: &[u8]) -> NineSResult<Vec<u8>> {
        let seed = self.get_seed()?;
        let key = crate::crypto::derive_key(&seed, path.as_bytes())?;
        let (nonce, ciphertext) =
            crate::crypto::encrypt_with_aad(&key, plaintext, path.as_bytes())?;

        // Prepend nonce to ciphertext
        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    fn decrypt(&self, path: &str, ciphertext: &[u8]) -> NineSResult<Vec<u8>> {
        if ciphertext.len() < 12 {
            return Err(nine_s_core::errors::NineSError::Other(
                "ciphertext too short".into(),
            ));
        }

        let seed = self.get_seed()?;
        let key = crate::crypto::derive_key(&seed, path.as_bytes())?;
        let nonce: [u8; 12] = ciphertext[..12]
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid nonce".into()))?;
        let encrypted = &ciphertext[12..];

        crate::crypto::decrypt_with_aad(&key, &nonce, encrypted, path.as_bytes())
    }

    fn sign(&self, message: &[u8], key_path: KeyPath) -> NineSResult<[u8; 64]> {
        use ed25519_dalek::{Signer, SigningKey};

        let seed = self.get_seed()?;
        let path_bytes = key_path.path_string();
        let key = crate::crypto::derive_key(&seed, path_bytes.as_bytes())?;

        let signing_key = SigningKey::from_bytes(&key.0);
        let signature = signing_key.sign(message);
        Ok(signature.to_bytes())
    }

    fn verify(&self, message: &[u8], signature: &[u8], pubkey: &[u8]) -> NineSResult<bool> {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        if signature.len() != 64 || pubkey.len() != 32 {
            return Ok(false);
        }

        let sig_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid signature".into()))?;
        let pubkey_bytes: [u8; 32] = pubkey
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid pubkey".into()))?;

        let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid pubkey".into()))?;
        let signature = Signature::from_bytes(&sig_bytes);

        Ok(verifying_key.verify(message, &signature).is_ok())
    }

    fn public_key(&self, key_path: KeyPath) -> NineSResult<[u8; 32]> {
        use ed25519_dalek::SigningKey;

        let seed = self.get_seed()?;
        let path_bytes = key_path.path_string();
        let key = crate::crypto::derive_key(&seed, path_bytes.as_bytes())?;

        let signing_key = SigningKey::from_bytes(&key.0);
        Ok(signing_key.verifying_key().to_bytes())
    }

    fn derive_protocol_seed(&self, protocol: Protocol) -> NineSResult<[u8; 64]> {
        use hkdf::Hkdf;
        use sha2::Sha512;

        let master_seed = self.get_seed()?;
        let hk = Hkdf::<Sha512>::new(None, &master_seed);
        let mut child_seed = [0u8; 64];
        hk.expand(protocol.hkdf_info(), &mut child_seed)
            .map_err(|_| nine_s_core::errors::NineSError::Other("HKDF expand failed".into()))?;
        Ok(child_seed)
    }
}

// =============================================================================
// GenericKeychain<S> - Parametric Keychain with Pluggable Storage
// =============================================================================

/// Generic keychain with pluggable storage backend.
///
/// This is the core keychain implementation that handles all cryptographic
/// operations. Storage is delegated to the `SecureStorage` trait, allowing
/// the same crypto code to work with different backends:
///
/// - `FileStorage`: File-based (development/testing)
/// - Future: `iOSKeychainStorage`, `AndroidKeystoreStorage`
///
/// # Example
///
/// ```ignore
/// // OCaml functor style: GenericKeychain(FileStorage)
/// type PersistentKeychain = GenericKeychain<FileStorage>;
/// ```
#[cfg(feature = "wallet")]
pub struct GenericKeychain<S: SecureStorage> {
    /// Storage backend for persisting encrypted data.
    storage: S,
    /// In-memory cache of the seed (loaded from storage on first access).
    seed: std::sync::RwLock<Option<[u8; 64]>>,
}

#[cfg(feature = "wallet")]
impl<S: SecureStorage> GenericKeychain<S> {
    /// Storage keys for different data types.
    const SEED_KEY: &'static str = "seed.enc";
    const MNEMONIC_KEY: &'static str = "mnemonic.enc";
    const SALT_KEY: &'static str = "device.salt";
    /// Fixed info string for HKDF - used to derive the encryption key from salt.
    const HKDF_INFO: &'static [u8] = b"beebank-keychain-v1";
    /// Fixed IKM for device key - combined with salt for unique per-device key.
    const DEVICE_IKM: &'static [u8] = b"beebank-device-keychain";

    /// Creates a new keychain with the given storage backend.
    pub fn with_storage(storage: S) -> Self {
        Self {
            storage,
            seed: std::sync::RwLock::new(None),
        }
    }

    /// Gets or creates the device salt from storage.
    fn get_or_create_salt(&self) -> NineSResult<[u8; 32]> {
        use rand::RngCore;

        // Try to load existing salt
        if let Some(bytes) = self.storage.load(Self::SALT_KEY)? {
            if bytes.len() == 32 {
                let mut salt = [0u8; 32];
                salt.copy_from_slice(&bytes);
                return Ok(salt);
            }
        }

        // Create new salt
        let mut salt = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut salt);

        // Store it (salt doesn't need cloud sync)
        self.storage.store(Self::SALT_KEY, &salt, false)?;

        Ok(salt)
    }

    /// Derives the encryption key from the device salt.
    fn derive_encryption_key(&self) -> NineSResult<crate::crypto::DerivedKey> {
        let salt = self.get_or_create_salt()?;
        crate::crypto::derive_key_with_salt(Self::DEVICE_IKM, &salt, Self::HKDF_INFO)
    }

    /// Loads the seed from storage into memory (if exists).
    fn load_seed(&self) -> NineSResult<()> {
        let Some(encrypted) = self.storage.load(Self::SEED_KEY)? else {
            return Ok(());
        };

        if encrypted.len() < 12 {
            return Err(nine_s_core::errors::NineSError::Other(
                "corrupted seed data".into(),
            ));
        }

        let key = self.derive_encryption_key()?;
        let nonce: [u8; 12] = encrypted[..12]
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid nonce".into()))?;
        let ciphertext = &encrypted[12..];

        let plaintext =
            crate::crypto::decrypt_with_aad(&key, &nonce, ciphertext, b"keychain-seed")?;

        if plaintext.len() != 64 {
            return Err(nine_s_core::errors::NineSError::Other(
                "invalid seed length".into(),
            ));
        }

        let mut seed = [0u8; 64];
        seed.copy_from_slice(&plaintext);

        let mut guard = self
            .seed
            .write()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
        *guard = Some(seed);

        Ok(())
    }

    /// Saves the seed to storage (encrypted).
    fn save_seed(&self, seed: &[u8; 64]) -> NineSResult<()> {
        let key = self.derive_encryption_key()?;
        let (nonce, ciphertext) = crate::crypto::encrypt_with_aad(&key, seed, b"keychain-seed")?;

        // Prepend nonce
        let mut encrypted = Vec::with_capacity(12 + ciphertext.len());
        encrypted.extend_from_slice(&nonce);
        encrypted.extend_from_slice(&ciphertext);

        // Store with cloud sync enabled for recovery
        self.storage.store(Self::SEED_KEY, &encrypted, true)?;

        Ok(())
    }

    /// Saves the mnemonic to storage (encrypted).
    fn save_mnemonic(&self, mnemonic: &str) -> NineSResult<()> {
        let key = self.derive_encryption_key()?;
        let (nonce, ciphertext) =
            crate::crypto::encrypt_with_aad(&key, mnemonic.as_bytes(), b"keychain-mnemonic")?;

        // Prepend nonce
        let mut encrypted = Vec::with_capacity(12 + ciphertext.len());
        encrypted.extend_from_slice(&nonce);
        encrypted.extend_from_slice(&ciphertext);

        // Store with cloud sync enabled for recovery
        self.storage.store(Self::MNEMONIC_KEY, &encrypted, true)?;

        Ok(())
    }

    /// Loads the mnemonic from storage (decrypts).
    fn load_mnemonic(&self) -> NineSResult<String> {
        let encrypted = self.storage.load(Self::MNEMONIC_KEY)?.ok_or_else(|| {
            nine_s_core::errors::NineSError::Other(
                "no mnemonic stored (seed may have been created before BIP39 support)".into(),
            )
        })?;

        if encrypted.len() < 12 {
            return Err(nine_s_core::errors::NineSError::Other(
                "invalid mnemonic data".into(),
            ));
        }

        let key = self.derive_encryption_key()?;
        let nonce: [u8; 12] = encrypted[..12]
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid nonce".into()))?;
        let ciphertext = &encrypted[12..];

        let plaintext =
            crate::crypto::decrypt_with_aad(&key, &nonce, ciphertext, b"keychain-mnemonic")?;

        String::from_utf8(plaintext)
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid mnemonic encoding".into()))
    }

    fn get_seed(&self) -> NineSResult<[u8; 64]> {
        self.seed
            .read()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?
            .ok_or_else(|| nine_s_core::errors::NineSError::Other("no seed generated".into()))
    }

    /// Clears the keychain (removes seed and mnemonic from memory and storage).
    pub fn clear(&self) -> NineSResult<()> {
        // Clear memory
        {
            let mut guard = self
                .seed
                .write()
                .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
            *guard = None;
        }

        // Clear storage
        self.storage.delete(Self::SEED_KEY)?;
        self.storage.delete(Self::MNEMONIC_KEY)?;

        Ok(())
    }

    /// Ensures the seed is loaded from storage (if it exists).
    pub fn ensure_loaded(&self) -> NineSResult<()> {
        let needs_load = {
            let guard = self
                .seed
                .read()
                .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
            guard.is_none()
        };
        if needs_load {
            self.load_seed()?;
        }
        Ok(())
    }
}

/// Implement Keychain trait for GenericKeychain with any storage backend.
#[cfg(feature = "wallet")]
impl<S: SecureStorage> Keychain for GenericKeychain<S> {
    fn generate_seed(&self) -> NineSResult<SeedId> {
        use bip39::{Language, Mnemonic};
        use rand::RngCore;

        // Generate 256 bits of entropy for 24-word mnemonic
        let mut entropy = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut entropy);

        // Create BIP39 mnemonic from entropy
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("mnemonic generation failed: {e}"))
        })?;

        // Derive 64-byte seed from mnemonic
        let seed = mnemonic.to_seed("");

        // Save mnemonic to storage (encrypted) for later export
        self.save_mnemonic(mnemonic.to_string().as_str())?;

        // Save seed to storage
        self.save_seed(&seed)?;

        // Then update memory
        let mut guard = self
            .seed
            .write()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
        *guard = Some(seed);

        // Return hash of seed as ID (not the seed itself)
        let id = blake3::hash(&seed);
        Ok(SeedId(*id.as_bytes()))
    }

    fn import_seed(&self, mnemonic: &str) -> NineSResult<SeedId> {
        use bip39::{Language, Mnemonic};

        let mnemonic = Mnemonic::parse_in(Language::English, mnemonic).map_err(|e| {
            nine_s_core::errors::NineSError::Other(format!("invalid mnemonic: {e}"))
        })?;

        let seed = mnemonic.to_seed("");

        // Save mnemonic to storage (encrypted) for later export
        self.save_mnemonic(mnemonic.to_string().as_str())?;

        // Save seed to storage
        self.save_seed(&seed)?;

        // Then update memory
        let mut guard = self
            .seed
            .write()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
        *guard = Some(seed);

        let id = blake3::hash(&seed);
        Ok(SeedId(*id.as_bytes()))
    }

    fn has_seed(&self) -> NineSResult<bool> {
        // Ensure seed is loaded from storage
        self.ensure_loaded()?;
        let guard = self
            .seed
            .read()
            .map_err(|_| nine_s_core::errors::NineSError::Other("lock poisoned".into()))?;
        Ok(guard.is_some())
    }

    fn export_mnemonic(&self) -> NineSResult<String> {
        // Load and return the encrypted mnemonic from storage
        // Note: In production, this should require biometric/PIN verification
        // which is enforced at the VaultAuth layer before calling this
        self.load_mnemonic()
    }

    fn encrypt(&self, path: &str, plaintext: &[u8]) -> NineSResult<Vec<u8>> {
        // Ensure seed is loaded from storage
        self.ensure_loaded()?;
        let seed = self.get_seed()?;
        let key = crate::crypto::derive_key(&seed, path.as_bytes())?;
        let (nonce, ciphertext) =
            crate::crypto::encrypt_with_aad(&key, plaintext, path.as_bytes())?;

        // Prepend nonce to ciphertext
        let mut result = Vec::with_capacity(12 + ciphertext.len());
        result.extend_from_slice(&nonce);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    fn decrypt(&self, path: &str, ciphertext: &[u8]) -> NineSResult<Vec<u8>> {
        if ciphertext.len() < 12 {
            return Err(nine_s_core::errors::NineSError::Other(
                "ciphertext too short".into(),
            ));
        }

        // Ensure seed is loaded from storage
        self.ensure_loaded()?;
        let seed = self.get_seed()?;
        let key = crate::crypto::derive_key(&seed, path.as_bytes())?;
        let nonce: [u8; 12] = ciphertext[..12]
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid nonce".into()))?;
        let encrypted = &ciphertext[12..];

        crate::crypto::decrypt_with_aad(&key, &nonce, encrypted, path.as_bytes())
    }

    fn sign(&self, message: &[u8], key_path: KeyPath) -> NineSResult<[u8; 64]> {
        use ed25519_dalek::{Signer, SigningKey};

        // Ensure seed is loaded from storage
        self.ensure_loaded()?;
        let seed = self.get_seed()?;
        let path_bytes = key_path.path_string();
        let key = crate::crypto::derive_key(&seed, path_bytes.as_bytes())?;

        let signing_key = SigningKey::from_bytes(&key.0);
        let signature = signing_key.sign(message);
        Ok(signature.to_bytes())
    }

    fn verify(&self, message: &[u8], signature: &[u8], pubkey: &[u8]) -> NineSResult<bool> {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        if signature.len() != 64 || pubkey.len() != 32 {
            return Ok(false);
        }

        let sig_bytes: [u8; 64] = signature
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid signature".into()))?;
        let pubkey_bytes: [u8; 32] = pubkey
            .try_into()
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid pubkey".into()))?;

        let verifying_key = VerifyingKey::from_bytes(&pubkey_bytes)
            .map_err(|_| nine_s_core::errors::NineSError::Other("invalid pubkey".into()))?;
        let signature = Signature::from_bytes(&sig_bytes);

        Ok(verifying_key.verify(message, &signature).is_ok())
    }

    fn public_key(&self, key_path: KeyPath) -> NineSResult<[u8; 32]> {
        use ed25519_dalek::SigningKey;

        // Ensure seed is loaded from storage
        self.ensure_loaded()?;
        let seed = self.get_seed()?;
        let path_bytes = key_path.path_string();
        let key = crate::crypto::derive_key(&seed, path_bytes.as_bytes())?;

        let signing_key = SigningKey::from_bytes(&key.0);
        Ok(signing_key.verifying_key().to_bytes())
    }

    fn derive_protocol_seed(&self, protocol: Protocol) -> NineSResult<[u8; 64]> {
        use hkdf::Hkdf;
        use sha2::Sha512;

        // Ensure seed is loaded from storage
        self.ensure_loaded()?;
        let master_seed = self.get_seed()?;
        let hk = Hkdf::<Sha512>::new(None, &master_seed);
        let mut child_seed = [0u8; 64];
        hk.expand(protocol.hkdf_info(), &mut child_seed)
            .map_err(|_| nine_s_core::errors::NineSError::Other("HKDF expand failed".into()))?;
        Ok(child_seed)
    }
}

// =============================================================================
// PersistentKeychain - Type Alias for Backward Compatibility
// =============================================================================

/// Persistent keychain using file-based storage.
///
/// This is the OCaml functor pattern in Rust:
/// `type PersistentKeychain = GenericKeychain<FileStorage>`
///
/// For backward compatibility, this type alias preserves the existing API.
/// New code can use `GenericKeychain<S>` directly with different storage backends.
#[cfg(feature = "wallet")]
pub type PersistentKeychain = GenericKeychain<FileStorage>;

/// Backward-compatible constructors for PersistentKeychain.
#[cfg(feature = "wallet")]
impl PersistentKeychain {
    /// Creates a new persistent keychain using NINE_S_ROOT.
    ///
    /// The root path is resolved lazily on first use, allowing NINE_S_ROOT
    /// to be set after construction.
    pub fn new() -> NineSResult<Self> {
        let storage = FileStorage::from_env()?;
        Ok(GenericKeychain::with_storage(storage))
    }

    /// Creates a persistent keychain at a specific root path.
    pub fn with_root(root: PathBuf) -> NineSResult<Self> {
        let storage = FileStorage::new(root.join("keychain"));
        let keychain = GenericKeychain::with_storage(storage);
        keychain.ensure_loaded()?;
        Ok(keychain)
    }
}

#[cfg(feature = "wallet")]
impl Default for PersistentKeychain {
    fn default() -> Self {
        Self::new().expect("failed to create persistent keychain")
    }
}

// =============================================================================
// Migration: FileStorage → AppleKeychainStorage
// =============================================================================

/// Migrates keychain data from FileStorage to AppleKeychainStorage.
///
/// This migration runs automatically on first app launch after updating to
/// the platform keychain backend. It preserves the user's identity:
/// - Same seed → same mobinumber → same npub
///
/// After migration, file-based keys are deleted (the seed is now in iCloud Keychain).
#[cfg(all(feature = "wallet", any(target_os = "ios", target_os = "macos")))]
pub fn migrate_to_apple_keychain() -> NineSResult<MigrationResult> {
    // Check if file-based storage has data
    let file_storage = match FileStorage::from_env() {
        Ok(s) => s,
        Err(_) => return Ok(MigrationResult::NoDataToMigrate),
    };

    // Check if seed exists in file storage
    if !file_storage.exists(GenericKeychain::<FileStorage>::SEED_KEY)? {
        return Ok(MigrationResult::NoDataToMigrate);
    }

    // Check if already migrated (data exists in Apple Keychain)
    let apple_storage = AppleKeychainStorage::preventnow();
    if apple_storage.exists(GenericKeychain::<AppleKeychainStorage>::SEED_KEY)? {
        // Already in Apple Keychain - clean up file storage
        cleanup_file_storage(&file_storage)?;
        return Ok(MigrationResult::AlreadyMigrated);
    }

    // Load all data from file storage
    let seed_data = file_storage.load(GenericKeychain::<FileStorage>::SEED_KEY)?;
    let mnemonic_data = file_storage.load(GenericKeychain::<FileStorage>::MNEMONIC_KEY)?;
    let salt_data = file_storage.load(GenericKeychain::<FileStorage>::SALT_KEY)?;

    // Migrate to Apple Keychain
    // Note: We preserve the same encrypted format - the salt is used for decryption
    if let Some(seed) = seed_data {
        // Seed syncs to iCloud for cross-device recovery
        apple_storage.store(
            GenericKeychain::<AppleKeychainStorage>::SEED_KEY,
            &seed,
            true,
        )?;
    }

    if let Some(mnemonic) = mnemonic_data {
        // Mnemonic syncs to iCloud for cross-device recovery
        apple_storage.store(
            GenericKeychain::<AppleKeychainStorage>::MNEMONIC_KEY,
            &mnemonic,
            true,
        )?;
    }

    if let Some(salt) = salt_data {
        // Salt is device-specific, no sync (prevents cross-device decryption issues)
        // Actually, we need to sync the salt too, otherwise the encrypted data won't decrypt!
        // The encryption key is derived from HKDF(DEVICE_IKM, salt, HKDF_INFO).
        // If the salt differs between devices, decryption fails.
        // For iCloud recovery to work, we sync the salt.
        apple_storage.store(
            GenericKeychain::<AppleKeychainStorage>::SALT_KEY,
            &salt,
            true,
        )?;
    }

    // Clean up file storage after successful migration
    cleanup_file_storage(&file_storage)?;

    Ok(MigrationResult::Migrated)
}

/// Cleans up file-based storage after migration.
#[cfg(all(feature = "wallet", any(target_os = "ios", target_os = "macos")))]
fn cleanup_file_storage(storage: &FileStorage) -> NineSResult<()> {
    // Delete all keychain files
    let _ = storage.delete(GenericKeychain::<FileStorage>::SEED_KEY);
    let _ = storage.delete(GenericKeychain::<FileStorage>::MNEMONIC_KEY);
    let _ = storage.delete(GenericKeychain::<FileStorage>::SALT_KEY);
    Ok(())
}

/// Result of the migration attempt.
#[cfg(all(feature = "wallet", any(target_os = "ios", target_os = "macos")))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationResult {
    /// No file-based data exists - fresh install
    NoDataToMigrate,
    /// Data was successfully migrated from files to Apple Keychain
    Migrated,
    /// Data already exists in Apple Keychain - files cleaned up
    AlreadyMigrated,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(all(unix, feature = "wallet"))]
    #[test]
    fn file_storage_writes_owner_only_and_replaces_whole() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let s = FileStorage::new(dir.path().join("keychain"));
        s.store("seed.enc", b"first", false).unwrap();
        s.store("seed.enc", b"second", false).unwrap();
        assert_eq!(s.load("seed.enc").unwrap().unwrap(), b"second");
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("keychain/seed.enc")), 0o600);
        assert_eq!(mode(&dir.path().join("keychain")), 0o700);
        // No temp files left behind.
        assert_eq!(std::fs::read_dir(dir.path().join("keychain")).unwrap().count(), 1);
    }

    struct DummyKeychain;

    impl Keychain for DummyKeychain {
        fn generate_seed(&self) -> NineSResult<SeedId> {
            Ok(SeedId([0u8; 32]))
        }
        fn import_seed(&self, _mnemonic: &str) -> NineSResult<SeedId> {
            Ok(SeedId([1u8; 32]))
        }
        fn has_seed(&self) -> NineSResult<bool> {
            Ok(true)
        }
        fn export_mnemonic(&self) -> NineSResult<String> {
            Ok("mnemonic".to_string())
        }
        fn encrypt(&self, _path: &str, plaintext: &[u8]) -> NineSResult<Vec<u8>> {
            Ok(plaintext.to_vec())
        }
        fn decrypt(&self, _path: &str, ciphertext: &[u8]) -> NineSResult<Vec<u8>> {
            Ok(ciphertext.to_vec())
        }
        fn sign(&self, _message: &[u8], _key_path: KeyPath) -> NineSResult<[u8; 64]> {
            Ok([0u8; 64])
        }
        fn verify(&self, _message: &[u8], _signature: &[u8], _pubkey: &[u8]) -> NineSResult<bool> {
            Ok(true)
        }
        fn public_key(&self, _key_path: KeyPath) -> NineSResult<[u8; 32]> {
            Ok([0u8; 32])
        }
        fn derive_protocol_seed(&self, _protocol: Protocol) -> NineSResult<[u8; 64]> {
            Ok([0u8; 64])
        }
    }

    #[test]
    fn vault_auth_enforces_export() {
        let mut config = AuthConfig::default();
        config.export_mnemonic = AuthRequirement::Biometric;
        let vault = VaultAuth::new(DummyKeychain, config);
        assert!(vault.export_mnemonic(&AuthToken::None).is_err());
        assert!(vault.export_mnemonic(&AuthToken::Biometric).is_ok());
    }

    #[test]
    fn vault_auth_grace_allows_reuse() {
        let mut config = AuthConfig::default();
        config.decrypt = AuthRequirement::Pin;
        config.grace_period = Duration::from_secs(60);
        let vault = VaultAuth::new(DummyKeychain, config);
        assert!(vault
            .decrypt(&AuthToken::Pin("1234".into()), "/path", b"secret")
            .is_ok());
        assert!(vault
            .decrypt(&AuthToken::AlreadyUnlocked, "/path", b"secret")
            .is_ok());
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn software_keychain_generate_and_encrypt() {
        let keychain = SoftwareKeychain::new();
        assert!(!keychain.has_seed().unwrap());

        let _seed_id = keychain.generate_seed().unwrap();
        assert!(keychain.has_seed().unwrap());

        let plaintext = b"secret data";
        let path = "/vault/profile";

        let ciphertext = keychain.encrypt(path, plaintext).unwrap();
        let decrypted = keychain.decrypt(path, &ciphertext).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn software_keychain_sign_verify() {
        let keychain = SoftwareKeychain::new();
        keychain.generate_seed().unwrap();

        let message = b"hello world";
        let signature = keychain.sign(message, KeyPath::Signing).unwrap();
        let pubkey = keychain.public_key(KeyPath::Signing).unwrap();

        assert!(keychain.verify(message, &signature, &pubkey).unwrap());

        // Wrong message should fail
        assert!(!keychain.verify(b"wrong", &signature, &pubkey).unwrap());
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn software_keychain_import_mnemonic() {
        let keychain = SoftwareKeychain::new();

        // Standard BIP39 test vector
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed_id = keychain.import_seed(mnemonic).unwrap();

        assert!(keychain.has_seed().unwrap());
        assert!(!seed_id.0.iter().all(|&b| b == 0));
    }

    #[test]
    fn key_path_strings() {
        assert_eq!(KeyPath::Nostr.path_string(), "m/44'/1237'/0'/0/0");
        assert_eq!(KeyPath::Vault.path_string(), "m/44'/9999'/0'/0/0");
        assert_eq!(KeyPath::Sync.path_string(), "m/44'/9999'/0'/0/2");
        assert_eq!(KeyPath::Signing.path_string(), "m/44'/9999'/0'/0/3");
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn derive_protocol_seed_deterministic() {
        let keychain = SoftwareKeychain::new();
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        keychain.import_seed(mnemonic).unwrap();

        // Same protocol should give same seed
        let seed1 = keychain.derive_protocol_seed(Protocol::Bitcoin).unwrap();
        let seed2 = keychain.derive_protocol_seed(Protocol::Bitcoin).unwrap();
        assert_eq!(seed1, seed2);

        // Different protocols should give different seeds
        let nostr_seed = keychain.derive_protocol_seed(Protocol::Nostr).unwrap();
        assert_ne!(seed1, nostr_seed);

        // Seed should be 64 bytes
        assert_eq!(seed1.len(), 64);
        assert_eq!(nostr_seed.len(), 64);
    }

    #[cfg(feature = "wallet")]
    #[test]
    fn derive_protocol_seed_all_protocols_different() {
        let keychain = SoftwareKeychain::new();
        keychain.generate_seed().unwrap();

        let bitcoin = keychain.derive_protocol_seed(Protocol::Bitcoin).unwrap();
        let testnet = keychain
            .derive_protocol_seed(Protocol::BitcoinTestnet)
            .unwrap();
        let lightning = keychain.derive_protocol_seed(Protocol::Lightning).unwrap();
        let nostr = keychain.derive_protocol_seed(Protocol::Nostr).unwrap();
        let liquid = keychain.derive_protocol_seed(Protocol::Liquid).unwrap();

        // All should be different due to different HKDF info
        let seeds = [bitcoin, testnet, lightning, nostr, liquid];
        for i in 0..seeds.len() {
            for j in (i + 1)..seeds.len() {
                assert_ne!(
                    seeds[i], seeds[j],
                    "Protocol seeds {} and {} should differ",
                    i, j
                );
            }
        }
    }
}
