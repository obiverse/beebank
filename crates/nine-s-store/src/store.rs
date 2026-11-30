//! Filesystem-backed Store implementation with optional encryption.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[cfg(feature = "wallet")]
use base64::engine::general_purpose::STANDARD as BASE64;
#[cfg(feature = "wallet")]
use base64::Engine;
use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::namespace::{Namespace, NamespaceResult};
use nine_s_core::path;
use nine_s_core::scroll::Scroll;
use nine_s_core::watch::{WatchPattern, WatchReceiver, WatchSender};
use parking_lot::RwLock;
use serde_json::{json, Value};

use crate::anchor::Anchor;
use crate::backend::{Backend, StoredScroll};
use crate::crypto;
use crate::history::HistoryLog;
use crate::patch::Patch;

#[cfg_attr(not(feature = "std-channel"), allow(dead_code))]
#[derive(Clone, Debug)]
struct Watcher {
    pattern: WatchPattern,
    sender: WatchSender,
}

#[derive(Debug)]
struct StoreInner {
    backend: Backend,
    watchers: RwLock<Vec<Watcher>>,
    history: RwLock<HistoryLog>,
    closed: AtomicBool,
    key: Option<crypto::DerivedKey>,
}

/// Encrypted namespace that persists scrolls on disk.
#[derive(Clone, Debug)]
pub struct Store {
    inner: Arc<StoreInner>,
}

impl Store {
    fn new(backend: Backend, history: HistoryLog, key: Option<crypto::DerivedKey>) -> Self {
        Self {
            inner: Arc::new(StoreInner {
                backend,
                watchers: RwLock::new(Vec::new()),
                history: RwLock::new(history),
                closed: AtomicBool::new(false),
                key,
            }),
        }
    }

    /// Opens a store for the provided app key.
    #[allow(clippy::needless_return)] // Return needed for cfg-conditional blocks
    pub fn open(app: &str, master_key: &[u8]) -> NineSResult<Self> {
        let backend = Backend::open(app)?;
        #[cfg(feature = "wallet")]
        {
            let key = if master_key.is_empty() {
                None
            } else {
                Some(crypto::derive_key(master_key, app.as_bytes())?)
            };
            // Load history with encryption key for encrypted history support
            let history =
                crate::history::HistoryLog::load_with_key(backend.history_file(), key.clone())?;
            return Ok(Self::new(backend, history, key));
        }
        #[cfg(not(feature = "wallet"))]
        {
            if !master_key.is_empty() {
                return Err(NineSError::Other(
                    "wallet feature disabled; pass empty master_key".into(),
                ));
            }
            let history = HistoryLog::load(backend.history_file())?;
            Ok(Self::new(backend, history, None))
        }
    }

    /// Opens a store with per-app HKDF salt (recommended for new stores).
    ///
    /// # Arguments
    /// * `app` - Application identifier (used for key isolation via HKDF)
    /// * `master_key` - Master key material (e.g., from BIP39 seed)
    /// * `hkdf_salt` - Per-app random salt (use `crypto::generate_salt()` on first use, then persist)
    ///
    /// # Security
    /// This method uses per-app random salt for HKDF, providing better key isolation
    /// than `open()` which uses a hard-coded salt for backward compatibility.
    #[cfg(feature = "wallet")]
    pub fn open_with_salt(app: &str, master_key: &[u8], hkdf_salt: &[u8]) -> NineSResult<Self> {
        let backend = Backend::open(app)?;
        let key = if master_key.is_empty() {
            None
        } else {
            Some(crypto::derive_key_with_salt(
                master_key,
                hkdf_salt,
                app.as_bytes(),
            )?)
        };
        let history =
            crate::history::HistoryLog::load_with_key(backend.history_file(), key.clone())?;
        Ok(Self::new(backend, history, key))
    }

    /// Opens a store with password-based key derivation using Argon2id.
    ///
    /// # Arguments
    /// * `app` - Application identifier (used for key isolation via HKDF)
    /// * `password` - User password
    /// * `salt` - Salt for Argon2 (must be stored/retrieved separately, use `crypto::generate_argon2_salt()`)
    /// * `hkdf_salt` - Salt for HKDF (must be stored/retrieved separately, use `crypto::generate_salt()`)
    #[cfg(feature = "wallet")]
    pub fn open_with_password(
        app: &str,
        password: &[u8],
        salt: &[u8],
        hkdf_salt: &[u8],
    ) -> NineSResult<Self> {
        let backend = Backend::open(app)?;
        let master_key = crypto::derive_key_from_password(password, salt)?;
        let key = crypto::derive_key_with_salt(&master_key.0, hkdf_salt, app.as_bytes())?;
        let history =
            crate::history::HistoryLog::load_with_key(backend.history_file(), Some(key.clone()))?;
        Ok(Self::new(backend, history, Some(key)))
    }

    pub fn anchor(&self) -> NineSResult<Anchor> {
        self.ensure_open()?;
        self.ensure_history()?;
        // Acquire lock for consistent snapshot
        let _lock = self.inner.backend.acquire_lock()?;
        let root_hash = self.compute_root_hash()?;
        let seq = self.inner.history.read().last_seq();
        let anchor = Anchor::new(seq, root_hash);
        self.inner.backend.write_anchor(&anchor)?;
        Ok(anchor)
    }

    pub fn restore(&self, anchor_id: &str) -> NineSResult<()> {
        self.ensure_open()?;
        // Without history a restore would rebuild nothing and clear the data.
        self.ensure_history()?;
        // Acquire lock for restore operation
        let _lock = self.inner.backend.acquire_lock()?;
        let anchor = self
            .inner
            .backend
            .read_anchor(anchor_id)?
            .ok_or_else(|| NineSError::Other("anchor not found".into()))?;
        let history = self.inner.history.read();
        let scrolls = rebuild_from_history(history.iter(), anchor.seq)?;
        drop(history); // Release read lock before writing
        self.inner.backend.clear_data()?;
        for scroll in scrolls {
            self.write_scroll_raw_unlocked(scroll, false, false)?;
        }
        Ok(())
    }

    fn ensure_open(&self) -> NineSResult<()> {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(NineSError::Closed);
        }
        Ok(())
    }

    fn read_entry(&self, path: &str) -> NineSResult<Option<StoredScroll>> {
        self.inner.backend.read_scroll(path)
    }

    fn decode_entry(&self, path: &str, entry: StoredScroll) -> NineSResult<Scroll> {
        match entry {
            StoredScroll::Plain { scroll } => Ok(scroll),
            StoredScroll::Encrypted { nonce, ciphertext } => {
                let key = self
                    .inner
                    .key
                    .as_ref()
                    .ok_or_else(|| NineSError::Other("missing encryption key".into()))?;
                #[cfg(feature = "wallet")]
                {
                    let nonce = decode_base64(&nonce)?;
                    let ciphertext = decode_base64(&ciphertext)?;
                    let nonce = nonce
                        .as_slice()
                        .try_into()
                        .map_err(|_| NineSError::Other("invalid nonce size".into()))?;
                    // Use path as AAD to verify ciphertext belongs to this location (PNIP-0005)
                    let plaintext =
                        crypto::decrypt_with_aad(key, nonce, &ciphertext, path.as_bytes())?;
                    Ok(serde_json::from_slice(&plaintext)?)
                }
                #[cfg(not(feature = "wallet"))]
                {
                    let _ = (nonce, ciphertext, key);
                    Err(NineSError::Other(
                        "wallet feature disabled; cannot decode encrypted scroll".into(),
                    ))
                }
            }
        }
    }

    fn store_scroll(&self, scroll: &Scroll) -> NineSResult<StoredScroll> {
        if let Some(key) = &self.inner.key {
            #[cfg(feature = "wallet")]
            {
                let bytes = serde_json::to_vec(scroll)?;
                // Use path as AAD to bind ciphertext to location (PNIP-0005 §Security Hardening)
                let (nonce, ciphertext) =
                    crypto::encrypt_with_aad(key, &bytes, scroll.key.as_bytes())?;
                return Ok(StoredScroll::Encrypted {
                    nonce: encode_base64(&nonce),
                    ciphertext: encode_base64(&ciphertext),
                });
            }
            #[cfg(not(feature = "wallet"))]
            {
                let _ = key;
            }
        }
        Ok(StoredScroll::Plain {
            scroll: scroll.clone(),
        })
    }

    fn bump_version(&self, key: &str) -> NineSResult<u64> {
        let existing = self.read_entry(key)?;
        if let Some(entry) = existing {
            let scroll = self.decode_entry(key, entry)?;
            return Ok(scroll.metadata.version.saturating_add(1));
        }
        Ok(1)
    }

    fn notify_watchers(&self, scroll: &Scroll) {
        #[cfg(feature = "std-channel")]
        {
            let mut watchers = self.inner.watchers.write();
            watchers.retain(|watcher| {
                if watcher.pattern.matches(&scroll.key) {
                    watcher.sender.send(scroll.clone()).is_ok()
                } else {
                    true
                }
            });
        }
        #[cfg(not(feature = "std-channel"))]
        let _ = scroll;
    }

    fn ensure_history(&self) -> NineSResult<()> {
        if self.inner.history.read().is_off() {
            return Err(NineSError::Other("store opened with history off (nine_s_store::set_history)".into()));
        }
        Ok(())
    }

    fn write_scroll_raw(
        &self,
        scroll: Scroll,
        record_history: bool,
        notify: bool,
    ) -> NineSResult<Scroll> {
        self.ensure_open()?;
        // Acquire exclusive lock for write operation
        let _lock = self.inner.backend.acquire_lock()?;
        self.write_scroll_raw_unlocked(scroll, record_history, notify)
    }

    /// Internal write without acquiring lock (caller must hold lock).
    fn write_scroll_raw_unlocked(
        &self,
        mut scroll: Scroll,
        record_history: bool,
        notify: bool,
    ) -> NineSResult<Scroll> {
        self.ensure_open()?;
        path::validate(&scroll.key)?;

        if record_history {
            scroll.metadata.version = self.bump_version(&scroll.key)?;
        }
        let data_bytes = serde_json::to_vec(&scroll.data)?;
        scroll.metadata.hash = Some(blake3::hash(&data_bytes).to_hex().to_string());

        let stored = self.store_scroll(&scroll)?;
        self.inner.backend.write_scroll(&scroll.key, &stored)?;
        if record_history && !self.inner.history.read().is_off() {
            // Store full scroll snapshot for metadata preservation
            self.inner.history.write().append_scroll(
                scroll.key.clone(),
                Patch::replace(scroll.data.clone()),
                Some(scroll.clone()),
            )?;
        }
        if notify {
            self.notify_watchers(&scroll);
        }
        Ok(scroll)
    }

    fn compute_root_hash(&self) -> NineSResult<String> {
        let mut hasher = blake3::Hasher::new();
        let keys = self.list("/")?;
        for key in keys {
            if let Some(scroll) = self.read(&key)? {
                let hash = scroll.metadata.hash.clone().unwrap_or_default();
                hasher.update(key.as_bytes());
                hasher.update(hash.as_bytes());
            }
        }
        Ok(hasher.finalize().to_hex().to_string())
    }
}

impl Namespace for Store {
    fn read(&self, path: &str) -> NamespaceResult<Option<Scroll>> {
        self.ensure_open()?;
        path::validate(path)?;
        match self.read_entry(path)? {
            Some(entry) => Ok(Some(self.decode_entry(path, entry)?)),
            None => Ok(None),
        }
    }

    fn write(&self, path: &str, data: Value) -> NamespaceResult<Scroll> {
        self.ensure_open()?;
        path::validate(path)?;
        self.write_scroll_raw(Scroll::new(path, data), true, true)
    }

    fn write_scroll(&self, scroll: Scroll) -> NamespaceResult<Scroll> {
        self.write_scroll_raw(scroll, true, true)
    }

    fn list(&self, prefix: &str) -> NamespaceResult<Vec<String>> {
        self.ensure_open()?;
        self.inner.backend.list(prefix)
    }

    fn watch(&self, pattern: &WatchPattern) -> NamespaceResult<WatchReceiver> {
        self.ensure_open()?;
        #[cfg(feature = "std-channel")]
        {
            let (tx, rx) = std::sync::mpsc::channel();
            self.inner.watchers.write().push(Watcher {
                pattern: pattern.clone(),
                sender: tx,
            });
            Ok(rx)
        }
        #[cfg(not(feature = "std-channel"))]
        {
            let _ = pattern;
            Err(NineSError::WatchUnavailable(
                "Store::watch requires std-channel feature",
            ))
        }
    }

    fn close(&self) -> NamespaceResult<()> {
        self.inner.closed.store(true, Ordering::SeqCst);
        self.inner.watchers.write().clear();
        Ok(())
    }
}

fn rebuild_from_history<'a, I>(entries: I, up_to_seq: u64) -> NineSResult<Vec<Scroll>>
where
    I: Iterator<Item = &'a crate::history::HistoryEntry>,
{
    let mut scrolls: BTreeMap<String, Scroll> = BTreeMap::new();
    let mut versions: BTreeMap<String, u64> = BTreeMap::new();

    for entry in entries {
        if entry.seq > up_to_seq {
            break;
        }

        // Prefer scroll_snapshot if available (preserves full metadata)
        if let Some(snapshot) = &entry.scroll_snapshot {
            scrolls.insert(entry.path.clone(), snapshot.clone());
            versions.insert(entry.path.clone(), snapshot.metadata.version);
            continue;
        }

        // Fallback: reconstruct from patch (loses metadata like subject/verb/tense)
        let current = scrolls
            .get(&entry.path)
            .map(|scroll| scroll.data.clone())
            .unwrap_or_else(|| json!({}));
        let next_data = entry.patch.apply(&current)?;
        let version = versions.entry(entry.path.clone()).or_insert(0);
        *version = version.saturating_add(1);

        let mut scroll = Scroll::new(entry.path.clone(), next_data);
        scroll.metadata.version = *version;
        let data_bytes = serde_json::to_vec(&scroll.data)?;
        scroll.metadata.hash = Some(blake3::hash(&data_bytes).to_hex().to_string());
        scrolls.insert(entry.path.clone(), scroll);
    }

    Ok(scrolls.into_values().collect())
}

#[cfg(feature = "wallet")]
fn encode_base64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

#[cfg(feature = "wallet")]
fn decode_base64(value: &str) -> NineSResult<Vec<u8>> {
    BASE64
        .decode(value)
        .map_err(|_| NineSError::Other("invalid base64".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nine_s_core::watch::WatchPattern;
    use once_cell::sync::Lazy;
    use proptest::prelude::*;
    use serde_json::json;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    fn temp_store() -> (TempDir, Store, std::sync::MutexGuard<'static, ()>) {
        let guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = TempDir::new().expect("tempdir");
        std::env::set_var("NINE_S_ROOT", dir.path());
        let store = Store::open("demo", &[]).expect("store");
        (dir, store, guard)
    }

    #[test]
    fn write_read_list_roundtrip() {
        let (_dir, store, _guard) = temp_store();
        store
            .write("/wallet/balance", json!({"sats": 100}))
            .unwrap();

        let scroll = store.read("/wallet/balance").unwrap().unwrap();
        assert_eq!(scroll.key, "/wallet/balance");
        assert_eq!(scroll.data["sats"], 100);

        let paths = store.list("/wallet").unwrap();
        assert_eq!(paths, vec!["/wallet/balance".to_string()]);
    }

    #[test]
    fn watch_emits_on_write() {
        let (_dir, store, _guard) = temp_store();
        let pattern = WatchPattern::parse("/wallet/**").unwrap();
        let rx = store.watch(&pattern).unwrap();

        store.write("/wallet/tx/1", json!({"sats": 1})).unwrap();
        let scroll = rx.recv().unwrap();
        assert_eq!(scroll.key, "/wallet/tx/1");
    }

    #[test]
    fn anchors_and_restore_rebuild_state() {
        let (_dir, store, _guard) = temp_store();
        store.write("/wallet/one", json!({"sats": 1})).unwrap();
        store.write("/wallet/two", json!({"sats": 2})).unwrap();
        let anchor = store.anchor().unwrap();

        store.write("/wallet/two", json!({"sats": 20})).unwrap();
        store.restore(&anchor.id).unwrap();

        let restored = store.read("/wallet/two").unwrap().unwrap();
        assert_eq!(restored.data["sats"], 2);
    }

    proptest! {
        #[test]
        fn prop_anchor_restore(values in prop::collection::vec(0i64..1_000i64, 1..8), anchor_idx in 0usize..16) {
            let (_dir, store, _guard) = temp_store();
            let idx = anchor_idx % values.len();
            let mut anchor_id = None;
            let mut anchor_value = 0i64;

            for (i, value) in values.iter().enumerate() {
                store.write("/wallet/value", json!({"sats": value})).unwrap();
                if i == idx {
                    let anchor = store.anchor().unwrap();
                    anchor_value = *value;
                    anchor_id = Some(anchor.id);
                }
            }

            let anchor_id = anchor_id.unwrap();
            store.restore(&anchor_id).unwrap();

            let restored = store.read("/wallet/value").unwrap().unwrap();
            assert_eq!(restored.data["sats"], anchor_value);
        }
    }
}
