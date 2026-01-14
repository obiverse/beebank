//! SQLite-backed Namespace implementation.
//!
//! Provides ACID-compliant storage for scrolls with:
//! - Efficient prefix-based listing via SQL indexes
//! - Optional encryption (AES-256-GCM per scroll)
//! - Content-addressed blob storage
//! - Full-text search preparation (FTS5)
//!
//! ## Schema
//!
//! ```sql
//! CREATE TABLE scrolls (
//!     key TEXT PRIMARY KEY,
//!     type_ TEXT NOT NULL,
//!     data BLOB NOT NULL,
//!     metadata TEXT NOT NULL,
//!     version INTEGER NOT NULL DEFAULT 1,
//!     hash TEXT NOT NULL,
//!     deleted INTEGER NOT NULL DEFAULT 0,
//!     created_at TEXT NOT NULL,
//!     updated_at TEXT NOT NULL
//! );
//! ```
//!
//! ## Encryption
//!
//! When a key is provided, scroll data is encrypted before storage:
//! - Key derivation: HKDF-SHA256 from master key
//! - Encryption: AES-256-GCM with random nonce
//! - AAD: scroll path (binds ciphertext to location)

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::metadata::Metadata;
use nine_s_core::namespace::{Namespace, NamespaceResult};
use nine_s_core::path;
use nine_s_core::scroll::Scroll;
use nine_s_core::watch::{WatchPattern, WatchReceiver, WatchSender};
use parking_lot::{Mutex, RwLock};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use crate::crypto::{self, DerivedKey};

/// SQL schema version for migrations.
const SCHEMA_VERSION: i32 = 1;

/// SQL statements for schema creation.
const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_version (
    version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS scrolls (
    key TEXT PRIMARY KEY NOT NULL,
    type_ TEXT NOT NULL,
    data BLOB NOT NULL,
    metadata TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    hash TEXT NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scrolls_prefix ON scrolls(key);
CREATE INDEX IF NOT EXISTS idx_scrolls_deleted ON scrolls(deleted) WHERE deleted = 0;

CREATE TABLE IF NOT EXISTS blobs (
    hash TEXT PRIMARY KEY NOT NULL,
    data BLOB NOT NULL,
    mime_type TEXT,
    size INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
"#;

#[derive(Clone, Debug)]
struct Watcher {
    pattern: WatchPattern,
    sender: WatchSender,
}

struct SqliteInner {
    conn: Mutex<Connection>,
    watchers: RwLock<Vec<Watcher>>,
    closed: AtomicBool,
    key: Option<DerivedKey>,
}

impl std::fmt::Debug for SqliteInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteInner")
            .field("closed", &self.closed)
            .field("has_key", &self.key.is_some())
            .finish()
    }
}

/// SQLite-backed namespace implementing the 9S Namespace trait.
///
/// Thread-safe via internal mutex on the connection.
#[derive(Clone, Debug)]
pub struct SqliteNamespace {
    inner: Arc<SqliteInner>,
}

impl SqliteNamespace {
    /// Opens or creates a SQLite database at the given path.
    ///
    /// # Arguments
    /// * `path` - Path to the SQLite database file
    /// * `master_key` - Optional master key for encryption (empty = no encryption)
    /// * `app` - Application identifier for key derivation
    pub fn open(path: impl AsRef<Path>, master_key: &[u8], app: &str) -> NineSResult<Self> {
        let conn = Connection::open(path.as_ref())
            .map_err(|e| NineSError::Other(format!("failed to open sqlite: {e}")))?;

        // Enable WAL mode for better concurrency
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;")
            .map_err(|e| NineSError::Other(format!("failed to set pragmas: {e}")))?;

        // Initialize schema
        Self::init_schema(&conn)?;

        // Derive encryption key if master key provided
        let key = if master_key.is_empty() {
            None
        } else {
            Some(crypto::derive_key(master_key, app.as_bytes())?)
        };

        Ok(Self {
            inner: Arc::new(SqliteInner {
                conn: Mutex::new(conn),
                watchers: RwLock::new(Vec::new()),
                closed: AtomicBool::new(false),
                key,
            }),
        })
    }

    /// Opens an in-memory SQLite database (useful for testing).
    pub fn open_in_memory(master_key: &[u8], app: &str) -> NineSResult<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| NineSError::Other(format!("failed to open in-memory sqlite: {e}")))?;

        Self::init_schema(&conn)?;

        let key = if master_key.is_empty() {
            None
        } else {
            Some(crypto::derive_key(master_key, app.as_bytes())?)
        };

        Ok(Self {
            inner: Arc::new(SqliteInner {
                conn: Mutex::new(conn),
                watchers: RwLock::new(Vec::new()),
                closed: AtomicBool::new(false),
                key,
            }),
        })
    }

    fn init_schema(conn: &Connection) -> NineSResult<()> {
        // Check current schema version
        let version: Option<i32> = conn
            .query_row(
                "SELECT version FROM schema_version LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or(None);

        if version.is_none() {
            // Fresh database - create schema
            conn.execute_batch(SCHEMA_SQL)
                .map_err(|e| NineSError::Other(format!("failed to create schema: {e}")))?;
            conn.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                params![SCHEMA_VERSION],
            )
            .map_err(|e| NineSError::Other(format!("failed to set schema version: {e}")))?;
        } else if version != Some(SCHEMA_VERSION) {
            // Future: handle migrations here
            return Err(NineSError::Other(format!(
                "schema version mismatch: expected {SCHEMA_VERSION}, got {:?}",
                version
            )));
        }

        Ok(())
    }

    fn ensure_open(&self) -> NineSResult<()> {
        if self.inner.closed.load(Ordering::SeqCst) {
            return Err(NineSError::Closed);
        }
        Ok(())
    }

    fn encrypt_data(&self, path: &str, data: &[u8]) -> NineSResult<Vec<u8>> {
        match &self.inner.key {
            Some(key) => {
                let (nonce, ciphertext) = crypto::encrypt_with_aad(key, data, path.as_bytes())?;
                // Format: nonce (12 bytes) || ciphertext
                let mut out = Vec::with_capacity(12 + ciphertext.len());
                out.extend_from_slice(&nonce);
                out.extend_from_slice(&ciphertext);
                Ok(out)
            }
            None => Ok(data.to_vec()),
        }
    }

    fn decrypt_data(&self, path: &str, encrypted: &[u8]) -> NineSResult<Vec<u8>> {
        match &self.inner.key {
            Some(key) => {
                if encrypted.len() < 12 {
                    return Err(NineSError::Other("encrypted data too short".into()));
                }
                let (nonce, ciphertext) = encrypted.split_at(12);
                let nonce: [u8; 12] = nonce
                    .try_into()
                    .map_err(|_| NineSError::Other("invalid nonce".into()))?;
                crypto::decrypt_with_aad(key, &nonce, ciphertext, path.as_bytes())
            }
            None => Ok(encrypted.to_vec()),
        }
    }

    fn notify_watchers(&self, scroll: &Scroll) {
        let mut watchers = self.inner.watchers.write();
        watchers.retain(|watcher| {
            if watcher.pattern.matches(&scroll.key) {
                watcher.sender.send(scroll.clone()).is_ok()
            } else {
                true
            }
        });
    }

    fn now_iso() -> String {
        // Simple ISO 8601 timestamp without external dependencies
        let now = std::time::SystemTime::now();
        let duration = now
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let secs = duration.as_secs();
        // Format as ISO 8601 (approximate, good enough for ordering)
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            1970 + secs / 31536000,
            (secs % 31536000) / 2592000 + 1,
            (secs % 2592000) / 86400 + 1,
            (secs % 86400) / 3600,
            (secs % 3600) / 60,
            secs % 60
        )
    }

    /// Stores a blob by content hash. Returns the hash.
    pub fn store_blob(&self, data: &[u8], mime_type: Option<&str>) -> NineSResult<String> {
        self.ensure_open()?;
        let hash = blake3::hash(data).to_hex().to_string();
        let now = Self::now_iso();

        let encrypted = self.encrypt_data(&hash, data)?;

        let conn = self.inner.conn.lock();
        conn.execute(
            "INSERT OR IGNORE INTO blobs (hash, data, mime_type, size, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![hash, encrypted, mime_type, data.len() as i64, now],
        )
        .map_err(|e| NineSError::Other(format!("failed to store blob: {e}")))?;

        Ok(hash)
    }

    /// Retrieves a blob by content hash.
    pub fn get_blob(&self, hash: &str) -> NineSResult<Option<Vec<u8>>> {
        self.ensure_open()?;

        let conn = self.inner.conn.lock();
        let encrypted: Option<Vec<u8>> = conn
            .query_row("SELECT data FROM blobs WHERE hash = ?1", params![hash], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|e| NineSError::Other(format!("failed to get blob: {e}")))?;

        match encrypted {
            Some(data) => Ok(Some(self.decrypt_data(hash, &data)?)),
            None => Ok(None),
        }
    }
}

impl Namespace for SqliteNamespace {
    fn read(&self, path: &str) -> NamespaceResult<Option<Scroll>> {
        self.ensure_open()?;
        path::validate(path)?;

        let conn = self.inner.conn.lock();
        let result: Option<(String, Vec<u8>, String, i64, String)> = conn
            .query_row(
                "SELECT type_, data, metadata, version, hash FROM scrolls WHERE key = ?1 AND deleted = 0",
                params![path],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
            )
            .optional()
            .map_err(|e| NineSError::Other(format!("sqlite read error: {e}")))?;

        match result {
            Some((type_, encrypted_data, metadata_json, version, hash)) => {
                let decrypted = self.decrypt_data(path, &encrypted_data)?;
                let data: Value = serde_json::from_slice(&decrypted)?;
                let mut metadata: Metadata = serde_json::from_str(&metadata_json)?;
                metadata.version = version as u64;
                metadata.hash = Some(hash);

                Ok(Some(Scroll {
                    key: path.to_string(),
                    type_,
                    metadata,
                    data,
                }))
            }
            None => Ok(None),
        }
    }

    fn write(&self, path: &str, data: Value) -> NamespaceResult<Scroll> {
        self.ensure_open()?;
        path::validate(path)?;

        let scroll = Scroll::new(path, data);
        self.write_scroll(scroll)
    }

    fn write_scroll(&self, mut scroll: Scroll) -> NamespaceResult<Scroll> {
        self.ensure_open()?;
        path::validate(&scroll.key)?;

        let conn = self.inner.conn.lock();
        let now = Self::now_iso();

        // Get current version
        let current_version: Option<i64> = conn
            .query_row(
                "SELECT version FROM scrolls WHERE key = ?1",
                params![scroll.key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| NineSError::Other(format!("sqlite version check error: {e}")))?;

        let new_version = current_version.map(|v| v + 1).unwrap_or(1);
        scroll.metadata.version = new_version as u64;

        // Compute hash
        let data_bytes = serde_json::to_vec(&scroll.data)?;
        let hash = blake3::hash(&data_bytes).to_hex().to_string();
        scroll.metadata.hash = Some(hash.clone());

        // Encrypt data
        let encrypted = self.encrypt_data(&scroll.key, &data_bytes)?;

        // Serialize metadata (without version/hash - stored in columns)
        let metadata_json = serde_json::to_string(&scroll.metadata)?;

        // Upsert
        conn.execute(
            r#"
            INSERT INTO scrolls (key, type_, data, metadata, version, hash, deleted, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?7)
            ON CONFLICT(key) DO UPDATE SET
                type_ = excluded.type_,
                data = excluded.data,
                metadata = excluded.metadata,
                version = excluded.version,
                hash = excluded.hash,
                deleted = 0,
                updated_at = excluded.updated_at
            "#,
            params![
                scroll.key,
                scroll.type_,
                encrypted,
                metadata_json,
                new_version,
                hash,
                now
            ],
        )
        .map_err(|e| NineSError::Other(format!("sqlite write error: {e}")))?;

        drop(conn); // Release lock before notifying watchers
        self.notify_watchers(&scroll);

        Ok(scroll)
    }

    fn list(&self, prefix: &str) -> NamespaceResult<Vec<String>> {
        self.ensure_open()?;
        let prefix = path::normalize_prefix(prefix)?;

        let conn = self.inner.conn.lock();

        // Use LIKE for prefix matching, then filter by segment boundary
        let like_pattern = if prefix == "/" {
            "%".to_string()
        } else {
            format!("{}%", prefix)
        };

        let mut stmt = conn
            .prepare("SELECT key FROM scrolls WHERE key LIKE ?1 AND deleted = 0 ORDER BY key")
            .map_err(|e| NineSError::Other(format!("sqlite list prepare error: {e}")))?;

        let keys: Vec<String> = stmt
            .query_map(params![like_pattern], |row| row.get::<_, String>(0))
            .map_err(|e| NineSError::Other(format!("sqlite list error: {e}")))?
            .filter_map(|r| r.ok())
            .filter(|key| prefix == "/" || path::has_segment_boundary(&prefix, key))
            .collect();

        Ok(keys)
    }

    fn watch(&self, pattern: &WatchPattern) -> NamespaceResult<WatchReceiver> {
        self.ensure_open()?;

        let (tx, rx) = std::sync::mpsc::channel();
        self.inner.watchers.write().push(Watcher {
            pattern: pattern.clone(),
            sender: tx,
        });
        Ok(rx)
    }

    fn close(&self) -> NamespaceResult<()> {
        self.inner.closed.store(true, Ordering::SeqCst);
        self.inner.watchers.write().clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nine_s_core::watch::WatchPattern;
    use serde_json::json;

    fn test_ns() -> SqliteNamespace {
        SqliteNamespace::open_in_memory(&[], "test").unwrap()
    }

    fn test_ns_encrypted() -> SqliteNamespace {
        let key = [0x42u8; 32];
        SqliteNamespace::open_in_memory(&key, "test").unwrap()
    }

    #[test]
    fn write_read_roundtrip() {
        let ns = test_ns();
        ns.write("/wallet/balance", json!({"sats": 100})).unwrap();

        let scroll = ns.read("/wallet/balance").unwrap().unwrap();
        assert_eq!(scroll.key, "/wallet/balance");
        assert_eq!(scroll.data["sats"], 100);
        assert_eq!(scroll.metadata.version, 1);
    }

    #[test]
    fn write_increments_version() {
        let ns = test_ns();
        ns.write("/test", json!({"v": 1})).unwrap();
        let scroll = ns.write("/test", json!({"v": 2})).unwrap();
        assert_eq!(scroll.metadata.version, 2);

        let scroll = ns.write("/test", json!({"v": 3})).unwrap();
        assert_eq!(scroll.metadata.version, 3);
    }

    #[test]
    fn list_prefix() {
        let ns = test_ns();
        ns.write("/wallet/a", json!({})).unwrap();
        ns.write("/wallet/b", json!({})).unwrap();
        ns.write("/other/c", json!({})).unwrap();

        let keys = ns.list("/wallet").unwrap();
        assert_eq!(keys, vec!["/wallet/a", "/wallet/b"]);

        let all = ns.list("/").unwrap();
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn list_segment_boundary() {
        let ns = test_ns();
        ns.write("/foo", json!({})).unwrap();
        ns.write("/foobar", json!({})).unwrap();
        ns.write("/foo/bar", json!({})).unwrap();

        let keys = ns.list("/foo").unwrap();
        // Should NOT include /foobar (no segment boundary)
        assert_eq!(keys, vec!["/foo", "/foo/bar"]);
    }

    #[test]
    fn read_missing_returns_none() {
        let ns = test_ns();
        assert!(ns.read("/nonexistent").unwrap().is_none());
    }

    #[test]
    fn encrypted_roundtrip() {
        let ns = test_ns_encrypted();
        ns.write("/secret", json!({"password": "hunter2"})).unwrap();

        let scroll = ns.read("/secret").unwrap().unwrap();
        assert_eq!(scroll.data["password"], "hunter2");
    }

    #[test]
    fn watch_emits_on_write() {
        let ns = test_ns();
        let pattern = WatchPattern::parse("/wallet/**").unwrap();
        let rx = ns.watch(&pattern).unwrap();

        ns.write("/wallet/tx/1", json!({"sats": 1})).unwrap();
        let scroll = rx.recv().unwrap();
        assert_eq!(scroll.key, "/wallet/tx/1");
    }

    #[test]
    fn blob_store_retrieve() {
        let ns = test_ns();
        let data = b"hello world";
        let hash = ns.store_blob(data, Some("text/plain")).unwrap();

        let retrieved = ns.get_blob(&hash).unwrap().unwrap();
        assert_eq!(retrieved, data);
    }

    #[test]
    fn blob_encrypted() {
        let ns = test_ns_encrypted();
        let data = b"secret blob";
        let hash = ns.store_blob(data, None).unwrap();

        let retrieved = ns.get_blob(&hash).unwrap().unwrap();
        assert_eq!(retrieved, data);
    }

    #[test]
    fn close_prevents_operations() {
        let ns = test_ns();
        ns.close().unwrap();

        assert!(ns.read("/test").is_err());
        assert!(ns.write("/test", json!({})).is_err());
        assert!(ns.list("/").is_err());
    }
}
