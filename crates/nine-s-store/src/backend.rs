//! Filesystem layout management for the store.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use nine_s_core::errors::{NineSError, NineSResult};
use nine_s_core::path;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

const DATA_DIR: &str = "scrolls";
const HISTORY_DIR: &str = "history";
const ANCHORS_DIR: &str = "anchors";
const HISTORY_FILE: &str = "patches.jsonl";
const ROOT_SCROLL: &str = "__root__";
const SCROLL_FILE: &str = "scroll.json";
const SCROLL_SUFFIX: &str = ".scroll.json";
const LOCK_FILE: &str = ".store.lock";

#[derive(Debug, Clone)]
pub struct Backend {
    root: PathBuf,
    app: String,
    data_dir: PathBuf,
    history_file: PathBuf,
    anchors_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "encoding", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // Plain variant not boxed for simpler serialization
pub enum StoredScroll {
    Plain { scroll: nine_s_core::scroll::Scroll },
    Encrypted { nonce: String, ciphertext: String },
}

/// Exclusive file lock for cross-process synchronization.
///
/// The lock is automatically released when dropped.
#[derive(Debug)]
pub struct StoreLock {
    #[allow(dead_code)]
    file: File,
}

impl StoreLock {
    /// Acquires an exclusive lock on the given path.
    /// Blocks until the lock is available.
    pub fn acquire(path: &Path) -> NineSResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        file.lock_exclusive()
            .map_err(|e| NineSError::Other(format!("failed to acquire lock: {e}")))?;
        Ok(Self { file })
    }

    /// Tries to acquire an exclusive lock without blocking.
    /// Returns `Ok(None)` if the lock is held by another process.
    pub fn try_acquire(path: &Path) -> NineSResult<Option<Self>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock_exclusive() {
            Ok(()) => Ok(Some(Self { file })),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(NineSError::Other(format!("failed to acquire lock: {e}"))),
        }
    }
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // Unlock on drop; errors ignored in Drop
        let _ = self.file.unlock();
    }
}

/// Writes data atomically: temp file → fsync → rename.
///
/// Guarantees either old content or new content exists, never partial.
fn atomic_write(path: &Path, data: &[u8]) -> NineSResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| NineSError::Other("cannot atomic write to root".into()))?;

    // Create temp file in same directory (required for atomic rename on same filesystem)
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(data)?;
    temp.flush()?;

    // fsync to ensure data hits disk before rename
    temp.as_file().sync_all()?;

    // Atomic rename (POSIX guarantees atomicity on same filesystem)
    temp.persist(path)
        .map_err(|e| NineSError::Other(format!("atomic rename failed: {e}")))?;

    Ok(())
}

impl Backend {
    pub fn open(app: &str) -> NineSResult<Self> {
        if app.trim().is_empty() {
            return Err(NineSError::Other("app name cannot be empty".into()));
        }

        let root = resolve_root()?;
        let base = root.join(app);
        let data_dir = base.join(DATA_DIR);
        let history_dir = base.join(HISTORY_DIR);
        let anchors_dir = base.join(ANCHORS_DIR);
        let history_file = history_dir.join(HISTORY_FILE);

        fs::create_dir_all(&data_dir)?;
        fs::create_dir_all(&history_dir)?;
        fs::create_dir_all(&anchors_dir)?;

        Ok(Self {
            root,
            app: app.to_string(),
            data_dir,
            history_file,
            anchors_dir,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    pub fn history_file(&self) -> &Path {
        &self.history_file
    }

    pub fn anchors_dir(&self) -> &Path {
        &self.anchors_dir
    }

    /// Returns path to the store lock file.
    pub fn lock_file(&self) -> PathBuf {
        self.root.join(&self.app).join(LOCK_FILE)
    }

    /// Acquires exclusive lock for write operations.
    pub fn acquire_lock(&self) -> NineSResult<StoreLock> {
        StoreLock::acquire(&self.lock_file())
    }

    /// Tries to acquire exclusive lock without blocking.
    pub fn try_acquire_lock(&self) -> NineSResult<Option<StoreLock>> {
        StoreLock::try_acquire(&self.lock_file())
    }

    pub fn read_scroll(&self, key: &str) -> NineSResult<Option<StoredScroll>> {
        let path = self.scroll_path(key)?;
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(path)?;
        let stored: StoredScroll = serde_json::from_slice(&bytes)?;
        Ok(Some(stored))
    }

    pub fn write_scroll(&self, key: &str, stored: &StoredScroll) -> NineSResult<()> {
        let path = self.scroll_path(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(stored)?;
        atomic_write(&path, &bytes)
    }

    pub fn list(&self, prefix: &str) -> NineSResult<Vec<String>> {
        let prefix = path::normalize_prefix(prefix)?;
        let mut out = Vec::new();
        if !self.data_dir.exists() {
            return Ok(out);
        }
        self.walk_dir(&self.data_dir, &mut out)?;
        out.sort();
        if prefix == "/" {
            return Ok(out);
        }
        Ok(out
            .into_iter()
            .filter(|key| path::has_segment_boundary(&prefix, key))
            .collect())
    }

    pub fn clear_data(&self) -> NineSResult<()> {
        if self.data_dir.exists() {
            fs::remove_dir_all(&self.data_dir)?;
        }
        fs::create_dir_all(&self.data_dir)?;
        Ok(())
    }

    pub fn read_anchor(&self, id: &str) -> NineSResult<Option<crate::anchor::Anchor>> {
        let path = self.anchors_dir.join(format!("{id}.json"));
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(path)?;
        let anchor: crate::anchor::Anchor = serde_json::from_slice(&bytes)?;
        Ok(Some(anchor))
    }

    pub fn write_anchor(&self, anchor: &crate::anchor::Anchor) -> NineSResult<()> {
        let path = self.anchors_dir.join(format!("{}.json", anchor.id));
        let bytes = serde_json::to_vec_pretty(anchor)?;
        atomic_write(&path, &bytes)
    }

    fn walk_dir(&self, dir: &Path, out: &mut Vec<String>) -> NineSResult<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                self.walk_dir(&path, out)?;
                continue;
            }

            let file_name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default();
            let root_file = format!("{ROOT_SCROLL}{SCROLL_SUFFIX}");
            if file_name != SCROLL_FILE && file_name != root_file {
                continue;
            }
            let key = self.key_from_path(&path)?;
            out.push(key);
        }
        Ok(())
    }

    fn scroll_path(&self, key: &str) -> NineSResult<PathBuf> {
        path::validate(key)?;
        if key == "/" {
            return Ok(self
                .data_dir
                .join(format!("{ROOT_SCROLL}{SCROLL_SUFFIX}")));
        }

        let mut out = self.data_dir.clone();
        for segment in path::segments(key) {
            out = out.join(segment);
        }
        Ok(out.join(SCROLL_FILE))
    }

    fn key_from_path(&self, path: &Path) -> NineSResult<String> {
        let rel = path
            .strip_prefix(&self.data_dir)
            .map_err(|_| NineSError::Other("path outside data dir".into()))?;
        let root_file = format!("{ROOT_SCROLL}{SCROLL_SUFFIX}");
        if rel.file_name() == Some(OsStr::new(&root_file)) {
            return Ok("/".to_string());
        }

        let mut segments = Vec::new();
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        for part in parent.iter() {
            segments.push(
                part.to_str()
                    .ok_or_else(|| NineSError::Other("invalid utf-8 path".into()))?,
            );
        }
        if segments.is_empty() {
            return Err(NineSError::Other("invalid scroll path".into()));
        }
        Ok(format!("/{}", segments.join("/")))
    }
}

fn resolve_root() -> NineSResult<PathBuf> {
    if let Some(root) = std::env::var_os("NINE_S_ROOT") {
        return Ok(PathBuf::from(root));
    }
    if let Some(home) = std::env::var_os("HOME") {
        return Ok(PathBuf::from(home).join(".nine-s"));
    }
    Ok(std::env::current_dir()?.join(".nine-s"))
}
