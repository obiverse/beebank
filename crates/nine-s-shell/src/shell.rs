//! The Shell: an opaque, abstract type hiding 9S internals.
//!
//! Like OCaml's `type t` in a signature, Shell's internal structure is private.
//! Clients interact only through the five verbs.

use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::namespace::Namespace;
use nine_s_core::scroll::Scroll;
use nine_s_core::watch::{WatchPattern, WatchReceiver};
use nine_s_kernel::Kernel;
use nine_s_store::Store;
use serde_json::Value;

/// The Shell: declarative interface over 9S.
///
/// This is an **abstract type** in the OCaml sense:
/// - Internal representation is private (kernel, store, mounts)
/// - Only constructors (`open`) and the five verbs are exposed
/// - Clients cannot pattern-match or access internals
///
/// # Information Hiding
///
/// The Shell hides:
/// - Kernel routing and mount tables
/// - Store encryption and persistence
/// - Namespace trait dispatch
/// - Watch channel multiplexing
///
/// Clients see only: paths in, scrolls out.
pub struct Shell {
    /// Hidden: the routing kernel
    kernel: Kernel,
    /// Hidden: application identifier for diagnostics
    #[allow(dead_code)]
    app: String,
}

// ============================================================================
// Constructors (the only way to create a Shell)
// ============================================================================

impl Shell {
    /// Opens a shell for the given application.
    ///
    /// This is the sole entry point. All internal machinery (kernel, store,
    /// mounts) is bootstrapped and hidden from the caller.
    ///
    /// # Arguments
    ///
    /// * `app` - Application identifier (used for storage isolation)
    /// * `master_key` - Encryption key material (empty for plaintext)
    ///
    /// # Example
    ///
    /// ```ignore
    /// let shell = Shell::open("myapp", &[])?;
    /// ```
    pub fn open(app: &str, master_key: &[u8]) -> NineSResult<Self> {
        let store = Store::open(app, master_key)?;
        let mut kernel = Kernel::new();
        kernel.mount("/", Box::new(store))?;

        Ok(Shell {
            kernel,
            app: app.to_string(),
        })
    }

    /// Opens a shell with per-app HKDF salt for better key isolation.
    ///
    /// Recommended for new applications. The salt should be generated once
    /// with `crypto::generate_salt()` and persisted alongside the store.
    #[cfg(feature = "wallet")]
    pub fn open_with_salt(app: &str, master_key: &[u8], hkdf_salt: &[u8]) -> NineSResult<Self> {
        let store = Store::open_with_salt(app, master_key, hkdf_salt)?;
        let mut kernel = Kernel::new();
        kernel.mount("/", Box::new(store))?;

        Ok(Shell {
            kernel,
            app: app.to_string(),
        })
    }

    /// Opens a shell with password-based key derivation.
    ///
    /// Uses Argon2id for password stretching. Both salts should be generated
    /// once and persisted.
    #[cfg(feature = "wallet")]
    pub fn open_with_password(
        app: &str,
        password: &[u8],
        argon2_salt: &[u8],
        hkdf_salt: &[u8],
    ) -> NineSResult<Self> {
        let store = Store::open_with_password(app, password, argon2_salt, hkdf_salt)?;
        let mut kernel = Kernel::new();
        kernel.mount("/", Box::new(store))?;

        Ok(Shell {
            kernel,
            app: app.to_string(),
        })
    }
}

// ============================================================================
// The Five Verbs (the only operations)
// ============================================================================

impl Shell {
    /// **get**: Retrieve a scroll by path.
    ///
    /// Functional query—does not mutate state.
    ///
    /// # Returns
    ///
    /// * `Ok(Some(scroll))` - Scroll exists at path
    /// * `Ok(None)` - Path is valid but empty
    /// * `Err(_)` - Invalid path or system error
    ///
    /// # Example
    ///
    /// ```ignore
    /// if let Some(scroll) = shell.get("/notes/1")? {
    ///     println!("found: {}", scroll.data);
    /// }
    /// ```
    #[inline]
    pub fn get(&self, path: &str) -> NineSResult<Option<Scroll>> {
        self.kernel.read(path)
    }

    /// **put**: Store data at a path.
    ///
    /// Imperative mutation—creates or updates the scroll.
    /// Returns the stored scroll with updated metadata (version, hash).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let scroll = shell.put("/notes/1", json!({"title": "Hello"}))?;
    /// assert_eq!(scroll.metadata.version, 1);
    /// ```
    #[inline]
    pub fn put(&self, path: &str, data: Value) -> NineSResult<Scroll> {
        self.kernel.write(path, data)
    }

    /// **put_scroll**: Store a pre-constructed scroll.
    ///
    /// Preserves metadata (subject, verb, tense, etc.) from the input scroll.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let scroll = Scroll::new("/notes/1", json!({"title": "Hello"}))
    ///     .with_subject("user:alice")
    ///     .with_verb("creates");
    /// shell.put_scroll(scroll)?;
    /// ```
    #[inline]
    pub fn put_scroll(&self, scroll: Scroll) -> NineSResult<Scroll> {
        self.kernel.write_scroll(scroll)
    }

    /// **all**: List paths under a prefix.
    ///
    /// Functional query—enumerates without mutation.
    ///
    /// # Arguments
    ///
    /// * `prefix` - Path prefix to enumerate (use "/" for everything)
    ///
    /// # Example
    ///
    /// ```ignore
    /// for path in shell.all("/notes")? {
    ///     println!("  {}", path);
    /// }
    /// ```
    #[inline]
    pub fn all(&self, prefix: &str) -> NineSResult<Vec<String>> {
        self.kernel.list(prefix)
    }

    /// **on**: Subscribe to changes matching a pattern.
    ///
    /// Returns a receiver channel that yields scrolls when paths matching
    /// the pattern are written.
    ///
    /// # Pattern Syntax
    ///
    /// * `/notes/*` - Single segment wildcard
    /// * `/notes/**` - Multi-segment wildcard (recursive)
    /// * `/notes/1` - Exact path
    ///
    /// # Example
    ///
    /// ```ignore
    /// let rx = shell.on("/wallet/**")?;
    /// for scroll in rx.iter() {
    ///     println!("changed: {}", scroll.key);
    /// }
    /// ```
    #[inline]
    pub fn on(&self, pattern: &str) -> NineSResult<WatchReceiver> {
        let parsed = WatchPattern::parse(pattern)?;
        self.kernel.watch(&parsed)
    }

    /// **drop**: Release all resources.
    ///
    /// After calling drop, the shell is closed and further operations will fail.
    /// This is idempotent—calling multiple times is safe.
    ///
    /// # Example
    ///
    /// ```ignore
    /// shell.drop()?;
    /// // shell.get("/notes/1") would now return Err(Closed)
    /// ```
    #[inline]
    pub fn drop(&self) -> NineSResult<()> {
        self.kernel.close()
    }
}

// ============================================================================
// Mounting (for beenode to add namespaces)
// ============================================================================

impl Shell {
    /// Mount an additional namespace at the given prefix.
    ///
    /// This allows beenode to add specialized namespaces (wallet, nostr)
    /// without exposing the kernel directly.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let mut shell = Shell::open("myapp", &[])?;
    /// shell.mount("/wallet", Box::new(wallet_namespace))?;
    /// ```
    pub fn mount(
        &mut self,
        prefix: &str,
        namespace: Box<dyn Namespace>,
    ) -> NineSResult<()> {
        self.kernel.mount(prefix, namespace)
    }
}

// ============================================================================
// Convenience Methods (derived from the five verbs)
// ============================================================================

impl Shell {
    /// Check if a path exists.
    ///
    /// Convenience method: equivalent to `get(path).map(|o| o.is_some())`.
    #[inline]
    pub fn exists(&self, path: &str) -> NineSResult<bool> {
        self.get(path).map(|opt| opt.is_some())
    }

    /// Get a scroll or return an error if not found.
    ///
    /// Convenience method for when absence is an error condition.
    #[inline]
    pub fn require(&self, path: &str) -> NineSResult<Scroll> {
        self.get(path)?
            .ok_or_else(|| NineSError::Other(format!("required path not found: {path}")))
    }

    /// Count scrolls under a prefix.
    ///
    /// Convenience method: equivalent to `all(prefix).map(|v| v.len())`.
    #[inline]
    pub fn count(&self, prefix: &str) -> NineSResult<usize> {
        self.all(prefix).map(|v| v.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use once_cell::sync::Lazy;
    use serde_json::json;
    use std::sync::Mutex;
    use tempfile::TempDir;

    static ENV_LOCK: Lazy<Mutex<()>> = Lazy::new(|| Mutex::new(()));

    fn temp_shell(app: &str) -> (TempDir, Shell, std::sync::MutexGuard<'static, ()>) {
        let guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = TempDir::new().expect("tempdir");
        std::env::set_var("NINE_S_ROOT", dir.path());
        let shell = Shell::open(app, &[]).expect("shell");
        (dir, shell, guard)
    }

    #[test]
    fn five_verbs_work() {
        let (_dir, shell, _guard) = temp_shell("test-five-verbs");

        // put
        let scroll = shell.put("/notes/1", json!({"title": "Hello"})).unwrap();
        assert_eq!(scroll.key, "/notes/1");
        assert_eq!(scroll.metadata.version, 1);

        // get
        let retrieved = shell.get("/notes/1").unwrap().unwrap();
        assert_eq!(retrieved.data["title"], "Hello");

        // all
        let paths = shell.all("/notes").unwrap();
        assert_eq!(paths, vec!["/notes/1"]);

        // drop
        shell.drop().unwrap();
    }

    #[test]
    fn get_nonexistent_returns_none() {
        let (_dir, shell, _guard) = temp_shell("test-get-none");
        let result = shell.get("/does/not/exist").unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn put_updates_version() {
        let (_dir, shell, _guard) = temp_shell("test-version");

        let v1 = shell.put("/counter", json!({"n": 1})).unwrap();
        assert_eq!(v1.metadata.version, 1);

        let v2 = shell.put("/counter", json!({"n": 2})).unwrap();
        assert_eq!(v2.metadata.version, 2);
    }

    #[test]
    fn exists_and_require_convenience() {
        let (_dir, shell, _guard) = temp_shell("test-convenience");

        assert!(!shell.exists("/foo").unwrap());
        shell.put("/foo", json!({})).unwrap();
        assert!(shell.exists("/foo").unwrap());

        let scroll = shell.require("/foo").unwrap();
        assert_eq!(scroll.key, "/foo");

        let err = shell.require("/bar");
        assert!(err.is_err());
    }

    #[test]
    fn count_convenience() {
        let (_dir, shell, _guard) = temp_shell("test-count");

        assert_eq!(shell.count("/items").unwrap(), 0);
        shell.put("/items/a", json!({})).unwrap();
        shell.put("/items/b", json!({})).unwrap();
        assert_eq!(shell.count("/items").unwrap(), 2);
    }

    #[test]
    fn on_watch_receives_updates() {
        let (_dir, shell, _guard) = temp_shell("test-watch");

        let rx = shell.on("/wallet/**").unwrap();
        shell.put("/wallet/tx/1", json!({"sats": 100})).unwrap();

        let scroll = rx.recv().unwrap();
        assert_eq!(scroll.key, "/wallet/tx/1");
    }

    #[test]
    fn put_scroll_preserves_metadata() {
        let (_dir, shell, _guard) = temp_shell("test-put-scroll");

        let scroll = Scroll::new("/events/1", json!({"action": "click"}))
            .with_subject("user:alice")
            .with_verb("performs");

        let stored = shell.put_scroll(scroll).unwrap();
        assert_eq!(stored.metadata.subject, Some("user:alice".to_string()));
        assert_eq!(stored.metadata.verb, Some("performs".to_string()));
    }
}
